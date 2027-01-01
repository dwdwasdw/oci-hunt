"""GitHub Actions 용: 오라클 무료 ARM 서버(A1.Flex 2 OCPU / 12 GB) 자리 잡기.

워크플로가 이 스크립트를 실행하면, 한 번 실행 안에서 RUN_SECONDS 동안 GAP(60초)마다 계속 시도한다.
429(요청 과다)가 뜨면 간격을 60초부터 두 배씩 늘리되 최대 MAX_GAP(5분)까지, 다른 응답이 오면 다시 60초로 돌린다.
오라클 쪽 일시 오류(5xx)나 연결 끊김도 쉬었다가 다시 시도한다. 인증 실패·한도 초과 같은 오류만 실패로 끝난다.
서버를 잡으면 바로 멈춘다. 실행이 겹치지 않게 하는 건 워크플로의 concurrency 가 맡는다.
설정은 전부 GitHub Secrets(환경 변수)에서 읽는다. 이 저장소에는 비밀값이 없다.
- OCI_USER, OCI_TENANCY, OCI_FINGERPRINT, OCI_REGION, OCI_KEY(비밀키 PEM 전체)
- SSH_PUBLIC_KEY: 서버 접속용 공개키 한 줄
- DISCORD_WEBHOOK(선택): 성공하면 여기로 알림 (IP 는 안 보냄, 로그에도 안 찍음)
성공하거나 이미 mc-server 가 있으면 GITHUB_OUTPUT 에 done=true 를 남겨 워크플로가 스스로 꺼지게 한다.
"""
import base64
import json
import os
import sys
import time
import urllib.request

import oci

NAME = "mc-server"
SHAPE = "VM.Standard.A1.Flex"
OCPUS, MEMORY_GB, BOOT_GB = 2, 12, 100
GAP, MAX_GAP = 60, 300          # 기본 간격 60초, 429 때 최대 5분
RUN_SECONDS = int(os.environ.get("RUN_SECONDS", 5 * 3600 + 30 * 60))  # 한 번 실행 길이 (Actions 6시간 제한 안쪽)
MC_PORT = 25565  # 마인크래프트 서버 포트

# 오라클 우분투 이미지는 iptables 가 22번 말고 다 막아서, 첫 부팅 때 25565 를 열고 저장한다
CLOUD_INIT = f"""#!/bin/bash
iptables -I INPUT 6 -p tcp --dport {MC_PORT} -j ACCEPT
netfilter-persistent save
"""


def out(key, value):
    path = os.environ.get("GITHUB_OUTPUT")
    if path:
        with open(path, "a", encoding="utf-8") as f:
            f.write(f"{key}={value}\n")


def notify(text):
    url = os.environ.get("DISCORD_WEBHOOK", "").strip()
    if not url.startswith("https://"):
        return
    body = json.dumps({"content": text, "allowed_mentions": {"parse": []}}).encode()
    req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json", "User-Agent": "oci-hunter/1.0"})
    try:
        urllib.request.urlopen(req, timeout=15).read()
    except Exception as e:
        print("디스코드 알림 실패:", e)


def wait_state(get, want, timeout=900):
    end = time.time() + timeout
    while time.time() < end:
        if get().data.lifecycle_state == want:
            return True
        time.sleep(5)
    return False


def port_open(r):
    """이 보안 규칙이 어디서든 MC_PORT(TCP) 로 들어오는 걸 이미 허용하는지"""
    if r.source != "0.0.0.0/0" or r.protocol not in ("6", "all"):
        return False
    rng = r.tcp_options.destination_port_range if (r.protocol == "6" and r.tcp_options) else None
    return rng is None or rng.min <= MC_PORT <= rng.max


def ensure_network(net, comp):
    vcn = next((v for v in net.list_vcns(comp).data if v.display_name == "mc-vcn" and v.lifecycle_state == "AVAILABLE"), None)
    if vcn is None:
        vcn = net.create_vcn(oci.core.models.CreateVcnDetails(compartment_id=comp, cidr_blocks=["10.0.0.0/16"], display_name="mc-vcn", dns_label="mcvcn")).data
        wait_state(lambda: net.get_vcn(vcn.id), "AVAILABLE", 300)
    igw = next((g for g in net.list_internet_gateways(comp, vcn_id=vcn.id).data if g.lifecycle_state == "AVAILABLE"), None)
    if igw is None:
        igw = net.create_internet_gateway(oci.core.models.CreateInternetGatewayDetails(compartment_id=comp, vcn_id=vcn.id, is_enabled=True, display_name="mc-igw")).data
        wait_state(lambda: net.get_internet_gateway(igw.id), "AVAILABLE", 300)
    rt = net.get_route_table(vcn.default_route_table_id).data
    if not any(r.destination == "0.0.0.0/0" for r in (rt.route_rules or [])):
        rules = list(rt.route_rules or []) + [oci.core.models.RouteRule(destination="0.0.0.0/0", destination_type="CIDR_BLOCK", network_entity_id=igw.id)]
        net.update_route_table(rt.id, oci.core.models.UpdateRouteTableDetails(route_rules=rules))
    sn = next((s for s in net.list_subnets(comp, vcn_id=vcn.id).data if s.lifecycle_state == "AVAILABLE"), None)
    if sn is None:
        sn = net.create_subnet(oci.core.models.CreateSubnetDetails(compartment_id=comp, vcn_id=vcn.id, cidr_block="10.0.0.0/24", display_name="mc-subnet", dns_label="mcsub", prohibit_public_ip_on_vnic=False)).data
        wait_state(lambda: net.get_subnet(sn.id), "AVAILABLE", 300)
    sl = net.get_security_list(vcn.default_security_list_id).data
    rules = list(sl.ingress_security_rules or [])
    if not any(port_open(r) for r in rules):
        rules.append(oci.core.models.IngressSecurityRule(protocol="6", source="0.0.0.0/0", description="minecraft",
            tcp_options=oci.core.models.TcpOptions(destination_port_range=oci.core.models.PortRange(min=MC_PORT, max=MC_PORT))))
        net.update_security_list(sl.id, oci.core.models.UpdateSecurityListDetails(ingress_security_rules=rules))
    return sn


CONNECTION_ERRORS = (oci.exceptions.RequestException, oci.exceptions.ConnectTimeout)


def temporary(e):
    """다시 시도하면 풀릴 수 있는 오류인지 (요청 과다, 오라클 내부 오류, 연결 끊김)"""
    return isinstance(e, CONNECTION_ERRORS) or e.status == 429 or e.status >= 500


def describe(e):
    return f"{e.status} {e.code}" if isinstance(e, oci.exceptions.ServiceError) else type(e).__name__


def find_server(compute, comp):
    return next((i for i in compute.list_instances(comp, display_name=NAME).data
                 if i.lifecycle_state not in ("TERMINATED", "TERMINATING")), None)


def launch_details(compute, net, identity, comp):
    ad = identity.list_availability_domains(comp).data[0].name
    subnet = ensure_network(net, comp)
    imgs = [i for i in compute.list_images(comp, operating_system="Canonical Ubuntu", operating_system_version="24.04", shape=SHAPE, sort_by="TIMECREATED", sort_order="DESC").data if "Minimal" not in i.display_name]
    return oci.core.models.LaunchInstanceDetails(
        compartment_id=comp, availability_domain=ad, display_name=NAME, shape=SHAPE,
        shape_config=oci.core.models.LaunchInstanceShapeConfigDetails(ocpus=OCPUS, memory_in_gbs=MEMORY_GB),
        source_details=oci.core.models.InstanceSourceViaImageDetails(image_id=imgs[0].id, boot_volume_size_in_gbs=BOOT_GB),
        create_vnic_details=oci.core.models.CreateVnicDetails(subnet_id=subnet.id, assign_public_ip=True),
        metadata={"ssh_authorized_keys": os.environ["SSH_PUBLIC_KEY"].strip(),
                  "user_data": base64.b64encode(CLOUD_INIT.encode()).decode()},
    )


def main():
    config = {
        "user": os.environ["OCI_USER"], "tenancy": os.environ["OCI_TENANCY"],
        "fingerprint": os.environ["OCI_FINGERPRINT"], "region": os.environ.get("OCI_REGION", "ap-osaka-1"),
        "key_content": os.environ["OCI_KEY"],
    }
    oci.config.validate_config(config)
    comp = config["tenancy"]
    compute = oci.core.ComputeClient(config)
    net = oci.core.VirtualNetworkClient(config)
    identity = oci.identity.IdentityClient(config)

    deadline = time.time() + RUN_SECONDS
    while True:
        try:
            inst = find_server(compute, comp)
            if inst:
                print(f"이미 {NAME} 이(가) 있음 ({inst.lifecycle_state}). 끝.")
                out("done", "true")
                return
            details = launch_details(compute, net, identity, comp)
            break
        except (oci.exceptions.ServiceError, *CONNECTION_ERRORS) as e:
            if not temporary(e):
                raise
            if time.time() + GAP > deadline:
                sys.exit(f"준비 단계에서 오류가 계속됨: {describe(e)}")
            print(f"준비 중 일시 오류 {describe(e)} → {GAP}초 쉬고 다시")
            time.sleep(GAP)

    gap, n, hits = GAP, 0, 0  # hits: 429 연속 횟수
    unsure = False    # 직전 요청이 일시 오류로 끝나서, 서버가 실제로 만들어졌는지 모르는 상태
    answered = False  # "자리 없음"이나 429 같은 정상 응답을 한 번이라도 받았는지
    while True:
        n += 1
        try:
            # 오류로 보였어도 서버는 만들어졌을 수 있다. 두 대가 생기지 않게 먼저 확인한다
            inst = find_server(compute, comp) if unsure else None
            if inst is None:
                try:
                    inst = compute.launch_instance(details).data
                except (oci.exceptions.ServiceError, *CONNECTION_ERRORS) as e:
                    refused = isinstance(e, oci.exceptions.ServiceError) and (e.status < 500 or "capacity" in (e.message or "").lower())
                    unsure = not refused
                    raise
        except (oci.exceptions.ServiceError, *CONNECTION_ERRORS) as e:
            msg = (getattr(e, "message", "") or "").lower()
            if isinstance(e, oci.exceptions.ServiceError) and e.status == 429:
                gap = min(GAP * 2 ** hits, MAX_GAP)  # 60 → 120 → 240 → 300 → 300 ...
                hits += 1
                answered = True
                print(f"{n}번째 시도: 요청이 너무 많음 → {gap}초 쉬고 다시")
            elif isinstance(e, oci.exceptions.ServiceError) and "capacity" in msg:
                gap, hits, answered = GAP, 0, True
                print(f"{n}번째 시도: 자리 없음")
            elif temporary(e):
                gap, hits = GAP, 0
                print(f"{n}번째 시도: 일시 오류 {describe(e)} → {gap}초 쉬고 다시")
            else:
                # 인증 실패·한도 초과 같은 진짜 오류는 실패로 끝내서 GitHub 가 알려주게 한다
                sys.exit(f"{n}번째 시도: 다른 오류 {e.status} {e.code}: {e.message}")
            if time.time() + gap > deadline:
                if not answered:
                    sys.exit("이번 실행 내내 일시 오류만 나왔다. 오라클 상태를 확인해야 한다.")
                print("이번 실행 시간 끝. 다음 실행이 이어서 한다.")
                return
            time.sleep(gap)
            continue
        print("서버 생성 성공! 켜지는 중...")
        try:
            wait_state(lambda: compute.get_instance(inst.id), "RUNNING")
        except (oci.exceptions.ServiceError, *CONNECTION_ERRORS) as e:
            print(f"켜지는지 확인하다 오류 {describe(e)}. 서버는 이미 만들어졌으니 계속한다.")
        print("공인 IP 는 오라클 콘솔에서 확인 (공개 로그라 여기엔 안 찍음)")
        notify("🎉 오라클 무료 서버(2코어/12GB) 자리를 잡았어요! 곧 마크 서버를 옮길 준비를 할게요.")  # IP는 단톡방에도 로그에도 안 남김
        out("done", "true")
        return


if __name__ == "__main__":
    try:
        main()
    except KeyError as e:
        sys.exit(f"Secret 이 빠짐: {e}")
