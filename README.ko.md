# tc8-harness
W3C SCXML 기반 자동차용 이더넷 ECU 적합성 테스트 하네스 (OA TC8 Layer 3-7)

[![build-test](https://github.com/newmassrael/tc8-harness/actions/workflows/build-test.yml/badge.svg)](https://github.com/newmassrael/tc8-harness/actions/workflows/build-test.yml) [![smoke-test](https://github.com/newmassrael/tc8-harness/actions/workflows/smoke-test.yml/badge.svg)](https://github.com/newmassrael/tc8-harness/actions/workflows/smoke-test.yml) [![site](https://github.com/newmassrael/tc8-harness/actions/workflows/site.yml/badge.svg)](https://github.com/newmassrael/tc8-harness/actions/workflows/site.yml)

**Languages**: [English](README.md) · [한국어](README.ko.md)

**케이스 브라우저**: <https://newmassrael.github.io/tc8-harness/> — 543개의 활성 케이스 각각에 대한 페이지 (설명 + 검증 접근법 + 판정 + 패킷 타임라인 + 원본 SCXML + 소스 링크), 한국어/영어 지원.

## 적용 범위

`tc8-harness`는 vsomeip 기반 DUT(ECU)가 OA TC8 v3.0 Layer 3-7에 적합한지
검증합니다 — 대상 영역은 IPv4, ARP, ICMPv4, UDP, DHCPv4 client, link-local
autoconf, TCP, SOME/IP, SOME/IP-SD. 현재 코퍼스는 **543 / 543 활성 케이스
100% 스펙 커버리지**입니다.

**적용 범위 밖** (의도적으로 제외):

- OA의 공식 TC8 인증 제출 (Vector CANoe / TTCN-3 전용 — 본 도구는 사전
  검증 + CI 회귀 도구이지 인증 패키지가 아닙니다)
- Layer 1-2 (PHY, IEEE 802.1 Qav/Qbv TSN)
- EMC / 환경 테스트
- OA TC8 v3.0 외 스펙, OEM 커스텀 단정문

## 아키텍처

```mermaid
flowchart LR
  subgraph Tester["tester host (Linux)"]
    direction TB
    cap["capture<br/>libpcap (커널 내 BPF)"]
    dis["dissect<br/>RFC 기반 자체 디코더 + SOME/IP 자체 파서<br/>(libtins: TCP 재조립만)"]
    traits["케이스별 TestCaseTraits&lt;SM&gt;<br/>stimulus(Captured&, cfg, iface)<br/>verdictFor(State) → pass/fail/…"]
    sce["W3C SCXML 인터프리터 (내장 SCE)<br/>cpp:- 접두 cond + donedata<br/>&lt;sce:use template&gt; 재사용"]
    ut["upper-tester<br/>UDP:30600 바이너리 opcode"]
    cap --> dis --> traits --> sce --> ut
  end
  subgraph DUT["DUT (tc8-dut firmware)"]
    fw["vsomeip ECU fw"]
  end
  cap <-->|ethernet| fw
  ut -->|UT RPC| fw
```

각 TC8 케이스는 `tests/<case_id>/<case_id>.scxml` 한 개와, `TestCaseTraits<SM>`을
특수화하는 `src/sce_integration/include/sce_integration/cases/<case_id>.h` 한 개로 구성됩니다.
케이스 추가 = 이 두 파일만 작성하면 됩니다. 나머지(코드젠, 등록, BPF
그룹, `tests/_templates/*.sce-template.xml` 조각에 대한 빌드 의존성 추적)는
CMake가 SCE의 `--write-deps`를 통해 자동으로 처리합니다.

### 주요 기술 선택

| 레이어 | 선택 | 이유 |
|--------|------|------|
| 캡처 | **libpcap** (libtins 래퍼) | 성숙도, 이식성, 커널 내 BPF. L3-7에서는 하드웨어 타임스탬프 불필요. |
| SOME/IP 파싱 | **자체 C++ 파서** | Wireshark dissector는 GPL → Apache-2.0 + SCE AGPL(링크 예외 포함) 스택과 라이선스 비호환. 헤더는 50-100 LoC 수준으로 작음. |
| SOME/IP 페이로드 | **CommonAPI 생성 InputStream** | `.fidl` / `.fdepl`로 생성된 proxy 코드의 TLV / endian / alignment 로직 재사용. |
| 자극(stimulus) | **vsomeip C++ API 직접 사용** | mesh 추상화는 테스트 맥락에서 마찰 발생. vsomeip가 표준 클라이언트. |
| 오케스트레이션 | **W3C SCXML (SCE 정적 AOT)** | 케이스별 상태기계를 표준 포맷으로 작성 → C++로 AOT 컴파일. mesh 독립적. |
| 이벤트 주입 | `engine.raiseExternalEvent(...)` | SCE 표준 진입점. |
| 판정 보고 | `<final>` 상태 + `<donedata>` JSON | W3C 표준, 언어 무관. SCE의 `DoneData::getContent()`로 수집. |

### 테스트 케이스 구조

기본 경로:

```xml
<scxml xmlns="http://www.w3.org/2005/07/scxml"
       xmlns:cpp="urn:sce:cpp" version="1.0" initial="setup">

  <state id="setup">
    <onentry><send event="stimulus.fire"/></onentry>
    <transition event="stimulus.fire" target="waiting"/>
  </state>

  <state id="waiting">
    <onentry><send event="deadline_exceeded" delay="50ms"/></onentry>
    <transition event="captured.response" cond="cpp:ev.field_x == 42" target="pass"/>
    <transition event="deadline_exceeded" target="fail_timeout"/>
    <transition event="captured.response" target="fail_field"/>
  </state>

  <final id="pass"><donedata><content>{"verdict":"pass"}</content></donedata></final>
  <final id="fail_timeout"><donedata><content>{"verdict":"fail","reason":"no_response_within_50ms"}</content></donedata></final>
  <final id="fail_field"><donedata><content>{"verdict":"fail","reason":"field_x_mismatch"}</content></donedata></final>
</scxml>
```

타이밍 단정문은 관측된 이벤트와 `<send delay="…ms"/>` 기반 데드라인
이벤트 간의 전이 경합으로 표현 — W3C 표준이며 외부 스크립트 엔진의
클럭에 의존하지 않습니다.

## 개발 환경 설정

### 빌드 환경

모든 레인은 `flake.nix` 가 선언한 하나의 환경에서 빌드합니다. 컴파일러, CMake, Python,
libpcap 과 libtins, Rust 툴체인, `third_party/someip-stack.json` 의 SOME/IP 스택과 두
CommonAPI 코드 생성기, 고정된 리비전의 `sce-codegen` 이 들어 있습니다. 그 이미지는 안에
든 모든 것의 소스와 함께 GitHub Container Registry 에 배포되고, `nix/image.lock` 이
digest 로 그 이미지를 가리킵니다. `scripts/tc8-env` 가 그 이미지 안에서 명령을 실행하므로
머신에는 Docker 만 있으면 됩니다:

```sh
scripts/tc8-env run -- cmake -S . -B build-env -DCMAKE_BUILD_TYPE=Release
scripts/tc8-env run -- cmake --build build-env -j8
scripts/tc8-env run -- ctest --test-dir build-env --output-on-failure
```

저장소는 같은 경로로 마운트되고, 이미지 안에서 만든 빌드 트리는 이미지 안에서 씁니다. 그
프로그램들이 라이브러리를 거기서 찾기 때문입니다. Nix 가 설치되어 있으면 `nix develop` 이
같은 도구가 든 셸을 엽니다.

이미지가 빌드되는 재료(`flake.nix` 와 `nix/`, 스택 선언, vsomeip 와 그 패치, SCE 고정
리비전)가 바뀌면 이미지의 레시피가 새로 생깁니다. 변경이 `main` 에 들어가면 `env-image`
워크플로가 그것을 배포하고, `scripts/tc8-env image pin` 이 그 digest 를 `nix/image.lock`
에 씁니다. 그 커밋이 들어갈 때까지 build-test 의 잠금 검사는 실패합니다. 배포 전에 먼저
시험하려면 이미지를 여기서 빌드해 그 안에서 실행합니다:

```sh
TC8_ENV_IMAGE="$(scripts/tc8-env load)" scripts/tc8-env run -- <명령>
```

와이어 레인도 이미지 안에서 privileged 컨테이너로 돕니다. 네임스페이스, veth 페어,
tap 장치는 컨테이너 자신의 네트워크 네임스페이스 안에 만들어집니다:

```sh
scripts/tc8-env --privileged run -- dut/env/orchestrator/run-isolated.sh \
    dut/env/orchestrator/target/debug/tc8-orchestrator --workers 4 ICMPv4_TYPE_08
```

호스트에서 하는 빌드는 아래 도구를 씁니다. 테스터만 빌드하는 bx 명령(`build`,
`verify`, `harness-remote`)은 호스트에서 빌드합니다. 그 테스터는 호스트의 인터페이스에서
돌고, 이미지 안에서 빌드한 바이너리는 라이브러리를 이미지 안에서만 찾기 때문입니다.

### 사전 요구사항

- C++17 툴체인 (g++ 9+ 또는 clang 12+)
- cmake 3.16+
- libpcap-dev, libtins-dev
- quilt (`sudo apt install quilt`) — vsomeip 패치 시리즈를 적용
- Boost (system / thread / filesystem / log) — vsomeip 의존성
- python3 (스펙 인벤토리 도구)

### 부트스트랩 (신규 클론)

```sh
git clone --recursive <repo-url> tc8-harness
cd tc8-harness
git config core.hooksPath .githooks    # COMMIT_FORMAT.md 검사용 in-tree commit-msg 훅 활성화
sudo ./scripts/setup-vsomeip.sh        # quilt push -a → cmake build → /usr/local 설치
cmake -B build -DTC8_SCE_FIND_PACKAGE=OFF
cmake --build build -j4
```

비-재귀 클론을 받았다면 서브모듈을 먼저 채워야 합니다:

```sh
git submodule update --init --recursive
sudo ./scripts/setup-vsomeip.sh
```

`setup-vsomeip.sh`는 `VSOMEIP_INSTALL_PREFIX` (기본 `/usr/local`)를
존중합니다. CI는 vsomeip를 CommonAPI와 함께 `/opt/someip-stack`에
배치합니다.

### vsomeip 패치 추가

하네스는 `third_party/vsomeip/`로 vsomeip를 vendoring하고 (서브모듈 3.7.3
고정), `patches/vsomeip/series`에 quilt 시리즈를 오버레이합니다. 패치
추가 방법:

```sh
cd third_party/vsomeip
export QUILT_PATCHES="$(realpath ../../patches/vsomeip)"
quilt new 0002-<short-name>.patch
quilt add <files-to-edit>
# … 파일 수정 …
quilt refresh
quilt header -e 0002-<short-name>.patch    # Subject + 본문 추가 (왜)
cd ../..
sudo ./scripts/setup-vsomeip.sh             # 재팝 → 재푸시 → 재빌드 → 재설치
```

`patches/vsomeip/0001-relax-return-code-on-requests.patch`가 패치 형식, ABI
보존 규칙, upstream 버그 설명의 레퍼런스입니다. 패치는 외과적으로
유지하세요: whitelist 확대 대신 `MT_REQUEST`로 게이팅, `MT_RESPONSE`
검증은 그대로 유지, 추적 이슈에 대한 `Refs:` 라인을 첨부.

## 토폴로지 프로필

**오케스트레이터**는 *무엇을 테스트할지*(케이스 목록)와 *DUT가 어디에
있는지*를 토폴로지 프로필로 분리하며, `--topology NAME`으로 선택합니다(기본
`single-pc`). `external`과 `ssh-remote` 프로필은 추가로 `--topology-conf
FILE`(`dut/env/orchestrator/examples/` 아래의 TOML 사이트 서술자)을 받습니다:

| 프로필 | 테스터 | DUT | 워커 | DUT 스폰 | DUT 커널 컨디셔닝 | `--negative` |
|--------|--------|-----|------|----------|------------------|--------------|
| `single-pc` | 이 호스트의 netns | 참조 `tc8-dut`, 이 호스트의 netns | 무제한 | 케이스마다 | 가능 | 가능 |
| `external` | 이 호스트의 NIC | 이미 동작 중인 외부 장치 (target ECU, 두 번째 PC) | 1 | 안 함 — 동작 중 가정 | 불가 (로그됨) | 불가 (거부) |
| `ssh-remote` | 이 호스트의 NIC | 두 번째 Linux PC에서 SSH로 케이스마다 스폰되는 참조 `tc8-dut` | 1 | SSH로 케이스마다 | 불가 (로그됨) | 불가 (거부) |

배포 매트릭스 전체를 커버합니다: PC 1대(`single-pc`), PC↔PC
(`ssh-remote`, 또는 두 번째 PC가 자체 DUT 이미지를 돌리면
`external`), PC↔target ECU(`external`), target↔target(임베디드
Linux 테스터 *위에서* 오케스트레이터를 `--topology external|ssh-remote`로
실행 — 통합자에게 남는 것은 바이너리 크로스빌드뿐이고 오케스트레이션은
동일).

사이트 파라미터는 환경 변수 대신 `--topology-conf FILE`(TOML 서술자)로
전달합니다 — `sudo`의 `env_reset`이 NOPASSWD 규칙에서 환경 변수를 제거하기
때문입니다:

```toml
# external-dut.toml
iface = "eth1"
dut_ip = "192.168.10.2"
tester_ip = "192.168.10.1"
```

```sh
sudo dut/env/orchestrator/target/debug/tc8-orchestrator --topology external \
     --topology-conf external-dut.toml ICMPv4_TYPE_08 ARP_07 ...
```

프로필과 무관하게 보장되는 no-silent-failure 장치:

- **케이스 실행 전 프리플라이트**: 프로필 계약 검증(누락 훅/변수를
  전부 열거), 인터페이스 존재 + 링크 상태, DUT ICMP 도달성,
  SSH/원격 바이너리 검사(`ssh-remote`), 그리고 Upper Tester 프로브
  (`tc8-harness ut-ping` — 부작용 없는 UT `OpPing` 0x15; 응답은 DUT
  펌웨어가 구현한 최고 opcode도 보고합니다). `external`에서 UT 부재는
  기본 WARNING(`--topology-conf`의 `require_ut = true`로 치명화), `ssh-remote`는
  일시적 원격 `tc8-dut`를 스폰해 프로브하며 무응답은 원격 로그 덤프와
  함께 하드 실패입니다. 그 일시적 DUT는 두 가지 검사를 더 지불합니다 —
  위의 네 검사가 모두 통과해도 런 자체가 무의미할 수 있기 때문입니다:
  - **테스터가 DUT의 SD를 실제로 듣는지**(`tc8-harness sd-probe` — SD
    멀티캐스트 멤버십을 쥔 수동 캡처). Upper Tester는 유니캐스트라
    멀티캐스트 경로를 구조적으로 검사할 수 없습니다. 테스트 NIC에
    멀티캐스트 라우트가 없는 DUT 호스트는 나머지 모든 검사에 정상
    응답하면서 SD를 한 프레임도 내보내지 않으며, 이는 조용한 DUT처럼
    보이지만 DUT 결함이 아닙니다. SD 프레임이 0이면 런을 중단하고
    라우트를 지목합니다.
  - **reap이 실제로 동작하는지 증명**: 프로브 자신의 reap 이후에도
    `tc8-dut`가 살아남으면 launch와 reap의 권한이 다른 것입니다(아래
    `remote_wrap`). *두 번째* 케이스가 아니라 여기서 잡습니다 —
    생존자는 SD/Upper Tester 포트를 쥐고 있습니다.
- **명시적 SKIP**: 토폴로지가 실행할 수 없는 케이스(예: 보조
  인터페이스 없는 `DHCPv4_CLIENT_USAGE_01`)는 stdout, 요약, JUnit
  (`<skipped/>`) 세 곳 모두에 사유와 함께 SKIP으로 보고됩니다 —
  오해를 부르는 timeout FAIL이 아니라.
- **컨디셔닝 투명성**: 프로필이 적용할 수 없는 케이스별
  Linux-참조-DUT 커널 컨디셔닝(sysctl/neigh)은 케이스마다 로그되어
  (`INFO ... DUT-stack conditioning not applied`), single-pc 기준선과의
  판정 차이를 실행 출력만으로 설명할 수 있습니다.
- **실행 원장(ledger)**: 요약이 처리된 케이스 수를 스케줄된 총수와
  교차 검증합니다. 도중에 죽은 워커(크래시, stdin을 삼키는 자식
  프로세스)는 깨끗한 "all cases passed" 대신 하드 FATAL이 됩니다.
- **플래그 게이트**: 프로필 능력을 벗어나는 `--negative`,
  `--dut-first`, `--workers`는 시작 시점에 사유와 함께 거부됩니다.

### `ssh-remote` DUT에 역할이 요구하는 권한 주기

`suspendEthernetInterface`는 Upper Tester opcode입니다 — 적합한 DUT는 자기
링크를 스스로 내릴 수 있어야 하므로 `CAP_NET_ADMIN`은 로컬 패키징 취향이
아니라 DUT 역할의 일부입니다. `single-pc`에서는 DUT가 netns 안에서
오케스트레이터의 root를 물려받아 이 문제가 드러나지 않지만, SSH 너머에서는
드러나며 `remote_wrap`이 그 심(seam)입니다:

```toml
ssh_target = "developer@192.168.10.2"
remote_dut_bin = "/opt/tc8/tc8-dut"
# 원격 launch에 붙는 접두사. 보통은 sudo -n; 랩 픽스처, taskset,
# 컨테이너 클라이언트도 들어갈 수 있습니다.
remote_wrap = "sudo -n"
```

이 접두사는 launch뿐 아니라 **reap에도** 적용됩니다. 편의가 아닙니다 —
launch만 승격하면 DUT는 완전히 고쳐지지만 *reap 불가* 상태가 되고(ssh
사용자의 `pkill`은 root 프로세스에 시그널을 보낼 수 없습니다), 그 생존자가
첫 케이스 이후 모든 케이스에서 SD/Upper Tester 포트를 쥡니다. `[dut]`의
`start`/`stop` 쌍이 말하는 규칙과 같되, 이 라이프사이클에 필요한 만큼만
좁힌 것입니다: 바이너리는 여전히 우리 것이라 *셀렉터*는 도출 가능하고
(`pkill -x tc8-dut`), 사이트가 공급하는 것은 *권한*입니다. 그 쌍이 실제로
동작하는지는 가정하지 않고 프리플라이트에서 측정합니다 — DUT 바이너리는
허용하되 `pkill`은 허용하지 않는 sudoers 규칙은 프로비저닝 단계에서 시도한
reap 명령과 함께 런을 실패시킵니다.

비기본 프로필의 자가-완결 검증 픽스처가
`dut/env/orchestrator/examples/`(`external-netns-fixture.toml`,
`ssh-remote-netns-fixture.toml`)에 있습니다 — 각각 `[fixture]` 셀렉터를
선언해 격리된 netns로 해당 배포 형태를 재현하며(`ssh-remote` 픽스처는 전용
`sshd` 포함) 어떤 단일 머신에서도 실행 가능합니다.

`lwip-tap` 프로필(`--topology lwip-tap`)은 한발 더 나아가 실제 임베디드
TCP/IP 스택(lwIP, `dut/lwip_dut/`)을 호스트 tap 위에서 구동합니다 — lwIP
소켓 API 위의 Upper Tester와 플랫폼별 known-fail 레저 포함. 검증된 편차
목록과 스윕 레시피는 `dut/lwip_dut/README.md`를 참고하세요.

### 임베디드 테스터용 크로스빌드 (target↔target)

임베디드 Linux 보드에서 테스터를 돌리는 것은 토폴로지 계층을 그대로
재사용합니다(보드 위에서 `--topology external|ssh-remote`); 남는 것은
바이너리 크로스빌드입니다. 레포지토리는 툴체인 파일과, 크로스 컴파일러만
설치된 호스트에서 의존성-경량 코어(SCE 엔진 + 엔디언 민감 코드가 몰린
모든 wire 빌더 / SOME/IP 디섹터)를 크로스 컴파일하는 portability-check
모드를 제공합니다:

```sh
sudo apt-get install g++-aarch64-linux-gnu
cmake -S . -B build-aarch64 \
      -DCMAKE_TOOLCHAIN_FILE=cmake/toolchains/aarch64-linux-gnu.cmake \
      -DTC8_PORTABILITY_CHECK=ON
cmake --build build-aarch64
```

전체 `tc8-harness` / `tc8-dut` 크로스빌드는 추가로 libpcap, libtins,
boost, vsomeip, CommonAPI를 담은 arm64 sysroot가 필요합니다
(`CMAKE_SYSROOT`를 지정하고 portability 플래그를 제거) — sysroot 구성은
통합자별 환경에 종속되므로 의도적으로 이 레포 범위 밖입니다.

### 벤더 중립 UTM SDK만 빌드하기 (SOME/IP 툴체인 불필요)

내보낸 `tc8-utm` SDK — 벤더 중립 AUTOSAR Testability UTM (`ProtocolServer`,
`MiddlewareModule` / `MiddlewareContext` 시임, POSIX `SocketBackend`,
테스터측 클라이언트, AUTOSAR 엔진 라이브러리) — 만 필요한 소비자는 SOME/IP
wire 스택이 필요 없습니다. 해당 타깃들은 세 개의 빌드 형태 옵션 뒤에 있으며
각각 기본값 `ON`입니다:

- `TC8_BUILD_HARNESS` — `tc8-harness` 테스터 실행 파일(SOME/IP wire 러너)과
  케이스별 상태 머신. vsomeip / CommonAPI 링크와 libpcap / libtins 캡처
  스택을 소유합니다.
- `TC8_BUILD_MOCK_DUT` — vsomeip / CommonAPI ETS 목 DUT (`tc8-dut`).
- `TC8_BUILD_UNIT_TESTS` — C++ 단위 테스트.

SOME/IP `find_package` 세트는 앞의 두 옵션에, 캡처 스택은 하네스 또는 단위
테스트에 게이트되므로 SDK 전용 configure 는 둘 다 필요 없습니다:

```sh
cmake -S . -B build-sdk \
      -DTC8_UTM_INSTALL=ON \
      -DTC8_BUILD_HARNESS=OFF \
      -DTC8_BUILD_MOCK_DUT=OFF \
      -DTC8_BUILD_UNIT_TESTS=OFF
cmake --build build-sdk
cmake --install build-sdk --component utm-sdk --prefix <dir>   # find_package(tc8-utm)
```

세 옵션을 모두 끄면 C++17 컴파일러와 CMake 만 있으면 되고, 호스트에 vsomeip3,
CommonAPI, CommonAPI-SomeIP, libpcap, libtins 가 필요 없습니다. 모든 기본
구성은 세 옵션을 `ON` 으로 유지하므로 전체 빌드는 그대로입니다.

## 단일 컴퓨터에서 테스트하기 (Linux netns)

하네스의 주된 개발 환경은 단일 호스트의 Linux network-namespace
샌드박스입니다. 두 개의 netns (`tc8-tester`, `tc8-dut`)가 veth 페어로
연결되며, in-tree `tc8-dut` 레퍼런스 펌웨어가 DUT 네임스페이스 안에서
구동됩니다. 두 번째 머신도, 물리 ECU도 필요하지 않습니다. 이는 CI의
self-hosted `[netns]` runner가 사용하는 토폴로지와 동일합니다.

### 왜 netns인가?

netns는 각 TC8 케이스에 사설 L2 브로드캐스트 도메인과 `CAP_NET_ADMIN` /
`CAP_NET_RAW` 권한을 부여합니다 — 즉, 하네스가 raw ARP / IPv4 / TCP
프레임을 직접 빚어서 보내고, wire-level 재전송을 관측하며, 인터페이스별
sysctl을 호스트에 영향 주지 않고 토글할 수 있습니다. veth 페어는 실제
이더넷 프레이밍을 end-to-end로 보존하므로 (libpcap 캡처 + BPF 필터가
실제 NIC에서와 동일하게 동작), 단 한 가지 주의점은 veth가 전송 시 기본
`CHECKSUM_PARTIAL`을 사용한다는 점입니다 (`setup-netns.sh`가 비활성화 —
이유는 스크립트의 TX-offload 섹션 참고).

### 토폴로지

두 네임스페이스는 같은 Linux 호스트 안에 있습니다 (kernel + libpcap + libtins):

```mermaid
flowchart LR
  subgraph TesterNS["netns: tc8-tester"]
    harness["tc8-harness test<br/>--case &lt;ID&gt; -i veth-tester"]
    vt["veth-tester<br/>172.16.0.1/24<br/>(alias 172.16.0.4/24)"]
    harness --> vt
  end
  subgraph DutNS["netns: tc8-dut"]
    vd["veth-dut<br/>172.16.0.2/24<br/>(alias 172.16.0.5/24)"]
    dut["tc8-dut (vsomeip + UT)<br/>UT UDP:30600<br/>SOME/IP 30490..30510"]
    vd --> dut
  end
  vt <-->|veth pair| vd
```

옵션: `USAGE_01` (Topology 2, `SECOND_VETH=1`) 용 두 번째 veth 페어:
`172.17.0.1/24 (veth-tester2)` ⇄ `172.17.0.2/24 (veth-dut2)`.

### 빠른 스모크 테스트 (첫 실행 권장)

`cmake --build build -j4` 빌드와 `setup-vsomeip.sh`로 패치된 vsomeip 설치가
끝났다면:

Rust **오케스트레이터**(`tc8-orchestrator`)가 유일한 드라이버입니다 — bash
`smoke-test.sh`는 오케스트레이터가 완전한 패리티에 도달하면서 은퇴했습니다.
한 번 빌드한 뒤 실행하세요:

```sh
( cd dut/env/orchestrator && cargo build )
ORCH=dut/env/orchestrator/target/debug/tc8-orchestrator

sudo "$ORCH"                                 # 워커 1개, 기본 케이스 (SOMEIPSRV_FORMAT_01)
sudo "$ORCH" ARP_03 ARP_05                   # 특정 케이스 한 개 이상
sudo "$ORCH" --workers 4 --negative          # 음성(negative) 단정문 묶음

# 정상 케이스 전체 묶음: 하네스가 케이스 집합을 열거하고(필터는 드라이버가
# 아니라 `--list-cases`에 있음) 오케스트레이터가 그 목록을 실행합니다 — CI가
# 쓰는 바로 그 형태:
sudo "$ORCH" --workers 4 $(build/tc8-harness test --list-cases \
    --exclude-deferred --exclude-platform-known-fail --exclude-serial \
  | awk '/^  [A-Z]/{print $1}')
```

오케스트레이터는 end-to-end로 다음을 모두 수행합니다:

1. `--workers N`개의 병렬 netns 페어 (`tc8-tester-$W` / `tc8-dut-$W`)를
   각각의 veth 페어, vsomeip 작업 디렉터리, 심볼릭 링크된 바이너리
   경로 (`/tmp/tc8-vsomeip.$$/$W/`) 와 함께 프로비저닝합니다.
2. 각 워커의 DUT 네임스페이스 안에서 `tc8-dut`를 올바른
   `VSOMEIP_CONFIGURATION` / `VSOMEIP_BASE_PATH` / `COMMONAPI_CONFIG`
   환경변수와 함께 실행합니다.
3. 대응되는 tester 네임스페이스에서 `tc8-harness test --case <id> -i
   veth-tester-$W`를 실행하고, DUT의 vsomeip 정체성(서비스/인스턴스 ID,
   포트, MAC)을 `--expect KEY=VALUE` 토큰으로 전달합니다.
4. 케이스 목록을 라운드 로빈으로 워커에 분배합니다.
5. 케이스별 타임아웃을 적용하고, 로그를 워커 작업 디렉터리(또는
   `--log-dir DIR`)에 모아두며, 녹색/적색 요약을 출력하고 실패가 하나라도
   있으면 0이 아닌 코드로 종료합니다.

워커 수는 호스트의 코어 수를 넘기지 마세요. [`-j8` 이상 빌드 병렬도
금지](#ci) 정책이 여기에도 적용됩니다 — `--workers 4`가 CI에서 검증된
상한입니다.

### 수동 진행 (단계별)

오케스트레이터가 자동화하는 흐름을 직접 확인하려면 동일한 흐름을 손으로
실행해 봅니다:

```sh
# 1. 빌드 (코드 변경 시 1회).
cmake --build build -j4

# 2. 두 netns + veth 페어 프로비저닝. Idempotent — 이전 상태가 있으면 정리부터.
sudo ./dut/env/setup-netns.sh                  # 단일 페어
sudo SECOND_VETH=1 ./dut/env/setup-netns.sh    # 두 번째 페어 추가 (USAGE_01)

# 3. DUT 네임스페이스 안에서 tc8-dut를 포어그라운드로 실행.
sudo ip netns exec tc8-dut env \
    COMMONAPI_CONFIG=$(pwd)/dut/dut_service/commonapi.ini \
    VSOMEIP_CONFIGURATION=$(pwd)/dut/dut_service/vsomeip.json \
    VSOMEIP_APPLICATION_NAME=tc8-dut \
    ./build/dut/dut_service/tc8-dut

# 4. 다른 셸에서 tester 네임스페이스 안에 케이스 실행.
sudo ip netns exec tc8-tester ./build/tc8-harness test \
    --case SOMEIPSRV_FORMAT_01 -i veth-tester -t 30 \
    --expect service_id=0xF4E7 --expect instance_id=0x0001 \
    --expect major_version=1   --expect ttl=3 \
    --expect minor_version=0   --expect eventgroup_id=0x0001 \
    --expect dut_iface_ip=172.16.0.2 \
    --expect udp_port=30502 --expect tcp_port=30501 \
    --expect sd_multicast_ip=224.244.224.245

# 5. 끝났으면 정리.
sudo ./dut/env/cleanup.sh
```

위 `--expect` 세트는 오케스트레이터가 `dut/dut_service/vsomeip.json` +
`ets.fidl`에서 유도하는 정체성 표면 그대로입니다(`dut/env/orchestrator/src/dispatch.rs`
참고). DUT를 다른 vsomeip 설정으로 교체한다면 양쪽을 함께 갱신하세요.

### 케이스 목록과 ID 규칙

```sh
./build/tc8-harness test --list-cases                       # 등록된 모든 케이스, 카테고리별 정렬
./build/tc8-harness test --list-cases --include-deprecated  # deprecated ID도 포함
./build/tc8-harness test --list-cases --vs-spec             # docs/spec/case_inventory.json 대비 커버리지 갭
./build/tc8-harness test --list-cases --vs-spec --strict    # 갭이 있으면 비-0 종료
./build/tc8-harness test --list-cases --exclude-deferred --exclude-platform-known-fail
                                                            # docs/spec/inventory_overrides.json에서
                                                            # expected:false / platform_known_fail:true 로
                                                            # 표시된 ID 제외
```

케이스 ID는 `<CATEGORY>_<NAME>_<NN>` 형식입니다 (예: `ARP_03`,
`SOMEIPSRV_FORMAT_14`, `TCP_BASICS_11`). 전체 코퍼스는 543개 활성 케이스로
100% 스펙 커버리지입니다.

### 음성 테스트 모드 (`--negative`)

`--negative`는 의도적으로 잘못된 `--expect` 토큰을 한 개
주입한(예: `arp.dut_iface_ip`를 DUT가 아닌 주소로) 큐레이션된 케이스를
실행해, SCXML이 대응되는 `fail:<reason>` final 상태에 도달하는지
확인합니다. "`expected.*` cond가 자명하게 참이 되어 어떤 DUT 동작이든
통과되는" 류의 회귀를 막아주는 가드입니다. 음성 row를 추가하려면 먼저
정상 모드에서 그 케이스가 녹색이어야 합니다. 음성 row는
`docs/spec/inventory_overrides.json`(케이스별 `neg_wrong_token` /
`neg_expect_fail` 축, 오케스트레이터가 `--negative`에서 구동)에 있습니다.

### 병렬 워커와 격리

`--workers N` 하나로 모든 격리가 해결됩니다. 내부적으로:

| 자원                | 범위                                 | 워커별로 분리하는 이유                                              |
|---------------------|--------------------------------------|---------------------------------------------------------------------|
| netns 페어          | `tc8-tester-$W` / `tc8-dut-$W`       | 독립된 L2 브로드캐스트 도메인, ARP 캐시, sysctl 상태                |
| veth 페어           | `veth-tester-$W` / `veth-dut-$W`     | 워커당 와이어 한 개, 워커 간 pcap 누출 없음                         |
| vsomeip 스크래치    | `/tmp/tc8-vsomeip.$$/$W/`            | UDS 소켓 + routing 소켓을 워커 간에 공유할 수 없음                  |
| 심볼릭 링크 바이너리 | `…/$W/{tc8-dut,tc8-harness}`         | `/proc/PID/cmdline` 범위 `pkill`로 워커 단위 원자적 정리 가능       |
| `$WORK_ROOT`        | `/tmp/tc8-workers.$$/$W/`            | 케이스별 로그, 캡처된 DUT MAC, junit 레코드 조각                    |

PID 범위화(`.$$` 접미)는 CI runner와 로컬 개발 실행이 같은 호스트에서
상태를 공유하지 않도록 합니다. 시작 시 stale-scope GC는 owner 셸이 사라진
디렉터리를 청소합니다.

### 케이스 단위로 pcap 캡처

두 가지 방법:

- 단일 케이스: `tc8-harness test --case <ID> --pcap-dump /tmp/case.pcap` —
  BPF 적용 후의 (케이스 범위) 모든 캡처 프레임을 그 경로로 기록.
  positive 대 negative 실행 결과를 diff하기에 유용.
- 오케스트레이터 전체 실행:
  `sudo dut/env/orchestrator/target/debug/tc8-orchestrator --log-dir /tmp/logs ...` —
  워커별 `tc8-{harness,dut}.log`를 보존. 오케스트레이터는 `--pcap-dump`를
  전달하지 않으므로, 한 케이스의 프레임을 캡처하려면 위의 케이스 단위
  형태(`tc8-harness test --case <ID> --pcap-dump ...`)로 그 케이스를 직접
  실행하세요.

### CI 소비용 JUnit XML

```sh
sudo dut/env/orchestrator/target/debug/tc8-orchestrator --workers 4 --junit-xml /tmp/tc8-smoke.xml
```

`dorny/test-reporter`(및 GitLab / Jenkins surefire collector)가 그대로
소비할 수 있는 Surefire 형태의 `<testsuites><testsuite><testcase>` 문서를
생성합니다. 워커별 조각은 `wait` 직후 합쳐지므로, 워커 N이 실패해도 워커
M의 레코드는 XML에 그대로 들어갑니다.

### 자주 만나는 함정

| 증상                                                                     | 원인                                                                                              | 해결                                                                                                       |
|--------------------------------------------------------------------------|----------------------------------------------------------------------------------------------------|------------------------------------------------------------------------------------------------------------|
| `setup-netns.sh` 도중 `tester→dut ping failed`                            | 이전 크래시로 남은 stale veth                                                                      | `cleanup.sh` 재실행. 그래도 안 되면 `sudo ip link del veth-tester` 후 재시도                              |
| 새 netns 뒤 첫 케이스가 ~5 s 지연                                         | Linux의 STALE→DELAY→PROBE (DUT 측 neigh 엔트리)                                                   | `setup-netns.sh`가 이미 `delay_first_probe_time=30`로 확대. 추가 조치 불필요                              |
| `--workers 4` 스모크가 TCP 재전송 타이밍 케이스에서 flaky                  | 부하 상태에서 pcap delivery jitter                                                                 | 해당 케이스(RETRANSMISSION_TO_03..06)는 커널-측 `OpQueryTcpInfo`로 이전됨 — jitter 영향 없음              |
| 커널 업데이트 후 vsomeip 클라이언트가 서로를 찾지 못함                    | `/tmp/tc8-vsomeip.$$`의 UDS / shm 잔여물                                                          | 스크래치가 PID 범위이므로, 오케스트레이터를 재실행하면 새 PID dir이 만들어짐                             |
| `quilt push -a`가 종료 코드 2                                              | 이전 서브모듈 동기화 후 `.pc/` 잔재                                                                | `setup-vsomeip.sh`는 먼저 `.pc/`를 삭제. quilt를 손으로 돌렸다면 `rm -rf third_party/vsomeip/.pc` 후 재시도 |
| `--negative` row가 실패를 예상하는데 통과해버림                            | `expected.*` cond가 자명하게 참이 됨                                                              | 정확히 `--negative`가 잡으려는 회귀 — 해당 SCXML cond를 수정                                              |

## 실제 타겟 ECU에서 테스트하기

이 하네스는 SCXML 케이스가 *호스트 또는 펌웨어 동작*이 아닌 *와이어
동작*을 기술하도록 설계되어 있습니다. 따라서 실제 ECU를 대상으로
가리키는 일은 코드 변경이 아니라 설정 변경입니다: `tc8-dut`를 타겟
펌웨어로 바꾸고, veth 페어를 물리 NIC로 바꾸며, DUT별 `--expect` 토큰을
공급하면 됩니다.

### 토폴로지

```mermaid
flowchart LR
  subgraph Tester["tester 호스트 (Linux PC)"]
    direction TB
    harness["build/tc8-harness test<br/>--case &lt;ID&gt; -i eth1 --expect …"]
    nic["eth1: 172.16.0.1/24<br/>(또는 사용자 토폴로지)"]
    harness --> nic
  end
  subgraph DUT["DUT (타겟 ECU)"]
    direction TB
    fw["벤더 펌웨어<br/>OA TC8 v3.0 스택<br/>SOME/IP 서비스"]
    ut_opt["Upper Tester (선택)<br/>UDP:30600"]
    fw --- ut_opt
  end
  nic <-->|이더넷 케이블| fw
```

tester는 netns 케이스와 *정확히 동일한* `tc8-harness` 바이너리를
실행합니다. 개념적으로 바뀌는 것은 DUT뿐입니다: `tc8-dut` 펌웨어가
`tc8-dut` netns에서 도는 대신, DUT는 와이어 너머에 있는 별도 장비가
됩니다.

### Tester 호스트 설정

tester 호스트에서 root 권한(또는 `CAP_NET_ADMIN` + `CAP_NET_RAW`를 가진
사용자)으로 실행합니다.

```sh
# 1. 전용 tester NIC 선택. 하네스는 libpcap promiscuous + BPF로 NIC을 엽니다.
#    공존 트래픽이 있어도 동작은 하지만, 격리된 결선이 판정을 결정적으로 만들어 줍니다.
TESTER_IF=eth1

# 2. tester IP 구성. DUT에 할당한 서브넷에 맞춥니다.
sudo ip link set "$TESTER_IF" up
sudo ip addr add 172.16.0.1/24 dev "$TESTER_IF"

# 3. SOME/IP-SD 멀티캐스트 경로 추가 (vsomeip 기본 그룹).
sudo ip route add 224.0.0.0/4 dev "$TESTER_IF"

# 4. TX 체크섬 오프로드 비활성화. 와이어가 최종 L4 체크섬을 운반해야
#    TCP_CHECKSUM_03 등이 검증을 단정할 수 있습니다.
sudo ethtool -K "$TESTER_IF" tx off

# 5. 커널-측 unicast NUD_PROBE 억제. ARP §4.2.4.2 absence 윈도 동안
#    tester 커널이 DUT를 향해 unicast ARP 프로브를 쏘면 SCXML 가드와
#    경합이 발생합니다.
sudo sysctl -w "net.ipv4.neigh.${TESTER_IF}.ucast_solicit=0"

# 6. DUT MAC을 tester에 영구 고정. <DUT_MAC>을 실제 값으로 교체.
#    이렇게 하지 않으면 tester 커널이 "DUT가 자신의 Request를 송신"하는
#    pass-guard와 경합할 수 있습니다 (ARP_07..15, Group C).
sudo ip neigh replace 172.16.0.2 lladdr <DUT_MAC> nud permanent dev "$TESTER_IF"
```

4–6단계는 `setup-netns.sh`가 `tc8-tester` 네임스페이스 안에 이미
적용하는 노브를 그대로 미러링한 것입니다. 이 노브들은 ARP / TCP를
녹색으로 만들기 위해 필요하며 스펙 위반이 아닙니다 — 스펙 단정문은 DUT
동작에 관한 것이고, tester-측 노브는 tester 커널이 자체적인 충돌
트래픽을 만들지 않도록 막는 역할만 합니다.

### DUT 측 요구사항

TC8 카테고리별로 DUT가 갖춰야 할 능력:

| 카테고리                                  | 필요 능력                                                                                              |
|-------------------------------------------|--------------------------------------------------------------------------------------------------------|
| §4.2 ARP                                  | RFC 826 ARP 응답기, 고정 IP 설정 가능                                                                  |
| §4.3 ICMPv4                               | RFC 792 echo / unreachable / parameter-problem / timestamp, PACKET_HOST 게이팅 정확                    |
| §4.4 IPv4                                 | RFC 791 forwarding / options / reassembly, ADDRESSING_01/02 + FRAGMENTS_05용 UT                        |
| §4.5 IPv4 Link-Local                      | RFC 3927 PROBE / ANNOUNCE / CONFLICT, §4.5 케이스용 UT (`OpStartLLAutoconf`, `OpAbortLLAutoconf`)      |
| §4.6 UDP                                  | RFC 768, 호출자 지정 Source/Destination IP(UI_07/_08) + 수신 포트 개수(UI_01) 케이스용 UT              |
| §4.7 DHCPv4 client                        | RFC 2131 INIT → SELECTING → REQUESTING → BOUND → RENEWING → REBINDING, `OpStartDhcpClient` 등 UT       |
| §4.8 TCP                                  | RFC 793 + 6298 + 1122, open/close/send/recv/abort/TCP_INFO 용 UT (`OpOpenTcpSocket` …)                 |
| §5.1.5 SOMEIPSRV (SD + format)            | vsomeip 호환 SOME/IP-SD, OfferService/FindService/SubscribeEventgroup/IPv4 Endpoint Options            |
| §5.1.6 SOMEIP_ETS                         | `dut/ets/`에 열거된 메서드들을 노출하는 SOME/IP 서비스                                                 |

와이어-전용 카테고리(ARP / ICMPv4 / IPv4 / TCP basics / SOMEIPSRV /
SOMEIP_ETS)는 Upper Tester가 필요하지 않습니다. 적합한 DUT를 연결하고
케이스를 돌리면 됩니다 — 판정은 관측된 프레임만으로 도출됩니다.

### 어떤 케이스가 Upper Tester를 요구하나?

Upper Tester(UT)는 UDP:30600 위의 tester가 발급하는 RPC 채널입니다. TC8
§4.8.5는 "별도 UDP 포트"를 요구하면서 와이어 포맷은 비특정으로 남깁니다
— 본 하네스는 `include/tc8/upper_tester_protocol.h`에 20개 opcode의
바이너리 프로토콜을 정의했습니다. 타겟 ECU가 UT를 구현하지 않더라도
대부분의 코퍼스는 그대로 돌릴 수 있습니다.

| TC8 하위 영역                       | UT 필요? | 사용 opcode                                                                                                                                                                                                       | UT 미구현 시 대응                                                                                       |
|-------------------------------------|----------|-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|----------------------------------------------------------------------------------------------------------|
| §4.2 ARP                             | 아니오   | —                                                                                                                                                                                                                  | 별도 조치 없음 — RFC 826 응답기가 있으면 동작                                                            |
| §4.3 ICMPv4                          | 아니오   | —                                                                                                                                                                                                                  | 별도 조치 없음                                                                                            |
| §4.4 IPv4 (HEADER / FRAGMENTS 대부분) | 부분     | `OpTriggerSendUdp`, `OpGetReceivedUdp` (ADDRESSING_01/02 + FRAGMENTS_05용)                                                                                                                                          | 두 opcode만 구현하면 30개 중 ~25개 동작                                                                  |
| §4.5 IPv4 Link-Local                 | 예       | `OpStartLLAutoconf`, `OpStartLLAutoconfBuggy`, `OpQueryLLAddress`, `OpAbortLLAutoconf`                                                                                                                              | opcode 0x0C…0x0F 구현, 또는 `--exclude-linux-known-fail` 식으로 클러스터 스킵                            |
| §4.6 UDP                             | 대체로 아니오 | `OpCreateUdpReceivePorts` (UI_01), `OpTriggerSendUdp` (UI_07/_08)                                                                                                                                                  | 해당 세 row를 위해 0x02 / 0x14만 구현, 나머지는 와이어-전용                                              |
| §4.7 DHCPv4 client                   | 예       | `OpStartDhcpClient`, `OpQueryDhcpLease`, `OpAbortDhcpClient`                                                                                                                                                       | opcode 0x10…0x12를 DUT의 DHCP 클라이언트와 연결                                                          |
| §4.8 TCP basics / closing / RTO      | 예       | `OpOpenTcpSocket`, `OpCloseTcpSocket`, `OpQueryTcpEstablished`, `OpSendTcpData`, `OpReceiveTcpData`, `OpShutdownTcpSocketWr`, `OpAbortTcpSocket`, `OpSendTcpDataPattern`, `OpReceiveTcpDataOob`, `OpQueryTcpInfo` | opcode 0x03…0x0B + 0x13 구현                                                                              |
| §5.1.5 SOMEIPSRV                     | 아니오   | —                                                                                                                                                                                                                  | vsomeip 호환 서비스이면 동작                                                                              |
| §5.1.6 SOMEIP_ETS                    | 아니오   | —                                                                                                                                                                                                                  | ETS 메서드 세트를 노출하는 서비스이면 동작 — UT 왕복 없음                                                |

각 opcode의 정확한 와이어 포맷은 `include/tc8/upper_tester_protocol.h`를
참조하세요 (모든 opcode 주석이 해당 TC8 §을 인용합니다).
`src/upper_tester/ut_server.cpp`가 레퍼런스 구현입니다 —
디스패치 루프와 opcode별 본문을 타겟 ECU의 RTOS / lwIP 등에 이식하면
됩니다. 전송은 DUT IP의 30600 포트로 UDP unicast이며, SOME/IP 프레이밍은
없습니다.

### 실행 불가능한 클러스터 스킵

`docs/spec/inventory_overrides.json`은 두 축을 가집니다:

- `expected: false` — 케이스가 이연된(deferred) 상태 (이번 릴리스 범위
  밖, 추후 세션, 또는 해당 overrides 파일의 대상 DUT에서 구현 불가).
- `platform_known_fail: true` — 해당 overrides 파일의 대상 DUT 플랫폼이
  가진 RFC 일탈 때문에 케이스가 실패하는 경우 (기본 파일은 Linux 레퍼런스
  DUT를 기술). strict-RFC DUT라면 통과합니다.

DUT 플랫폼마다 overrides 파일 하나를 소유합니다: 기본
`docs/spec/inventory_overrides.json`은 Linux 레퍼런스 DUT를 기술하고,
`--inventory-overrides PATH`로 다른 플랫폼의 파일(예: OEM 타겟 ECU,
레포 내 lwIP 픽스처)을 선택합니다.

`--list-cases --exclude-platform-known-fail`은 활성 overrides 파일의
known-fail 집합을 리스팅에서 제외합니다 — 하네스를 다른 타겟에 가리키고
DUT가 통과해야 할 케이스만 보고 싶을 때 유용합니다. 전체 CI-스모크 스킵
목록을 얻으려면 `--exclude-deferred`와 함께 쓰세요.

### 실제 DUT에 단일 케이스 실행

```sh
sudo ./build/tc8-harness test \
    --case SOMEIPSRV_FORMAT_01 -i eth1 -t 30 \
    --expect service_id=0xABCD \
    --expect instance_id=0x0010 \
    --expect major_version=2 \
    --expect ttl=5 \
    --expect minor_version=0 \
    --expect eventgroup_id=0x0001 \
    --expect dut_iface_ip=172.16.0.2 \
    --expect udp_port=30502 \
    --expect tcp_port=30501 \
    --expect sd_multicast_ip=224.244.224.245 \
    --pcap-dump /tmp/dut_format_01.pcap
```

필수 플래그:

- `-i / --interface` — tester NIC 이름
- `--case / -c` — 단일 케이스 ID

필수 `--expect` 키는 케이스에 따라 다릅니다. 기본 `--expect` 값은
`dut/dut_service/vsomeip.json`과 `dut/ets/ets.fidl`에서 옵니다
(오케스트레이터가 `dut/env/orchestrator/src/dispatch.rs`에서 유도). 서드파티
DUT에 대해서는 자체 SD 설정에서 값을 가져오세요:

| `--expect KEY=VALUE`             | 출처                                                                                                  |
|----------------------------------|-------------------------------------------------------------------------------------------------------|
| `service_id`                     | OfferService Service-ID 필드                                                                          |
| `instance_id`                    | OfferService Instance-ID 필드                                                                         |
| `major_version` / `minor_version`| OfferService Major / Minor                                                                            |
| `ttl`                            | OfferService Entry TTL                                                                                |
| `eventgroup_id`                  | SubscribeEventgroup Eventgroup-ID                                                                     |
| `dut_iface_ip`                   | DUT IPv4 Endpoint Option 주소                                                                         |
| `udp_port` / `tcp_port`          | DUT IPv4 Endpoint Option UDP / TCP 포트                                                               |
| `sd_multicast_ip`                | DUT가 FindService에 응답하는 SD 멀티캐스트 그룹 (vsomeip `service-discovery.multicast`)              |
| `mcast_ipv4` / `mcast_port`      | 멀티캐스트 이벤트그룹 옵션 주소 / 포트 (OPTIONS_11/14 에서만 사용)                                    |
| `arp.dut_iface_ip` / `…_mac` / `arp.tester_ip` / `arp.tester_mac` | ARP §4.2 판정 리터럴 (오케스트레이터 L2/L3 정체성 표면, `dispatch.rs`)              |

알아두면 좋은 다른 플래그:

- `--stimulus-wait 1500 --stimulus-retry 1000 --stimulus-emits 2` — 부트
  시퀀스 페이싱. tc8-dut의 vsomeip 부트스트랩은 ~1 s 정도. DUT의 SD
  `initial_delay`가 더 길다면(예: AUTOSAR PDU 스택은 종종 >2 s 대기)
  값을 늘리세요.
- `-t / --timeout` — 케이스당 wall-clock 상한 (기본 30 s). TIME-WAIT
  종료처럼 ~60 s wall이 의도된 케이스는 늘리세요.
- `--interface-secondary veth-tester2` — Topology 2 두 번째 인터페이스
  (`USAGE_01` 만 사용).

### 라이브 모니터 모드

```sh
sudo ./build/tc8-harness live -i eth1
```

NIC를 pcap-promiscuous로 열고 기본 SOME/IP BPF 필터(`bpf::someip()`)를
적용합니다. 케이스를 돌리기 전에 와이어 상태를 점검하는 데 유용 — DUT의
SD `cyclic_offer_delay` 주기로 OfferService 알림이 순환하는 게 보여야
합니다. 더 좁힌 필터를 쓰려면 `-f`로 BPF를 덮어쓰세요. 관찰 전용이며
SCXML도 판정도 없습니다.

### 오프라인 pcap 재생

```sh
./build/tc8-harness replay /tmp/captured.pcap
```

기존 pcap을 같은 디섹션 / 디스패치 파이프라인에 통과시킵니다. 실패 중인
케이스를 오프라인으로 분류할 때 유용 — 한 번 `--pcap-dump`로 캡처해두면
DUT를 다시 자극하지 않고 수정된 SCXML 가드에 대해 재생할 수 있습니다.
`--case` 플래그는 없습니다 — 재생은 live-capture와 같은 형태(디섹션 +
콘솔 로그)이며 테스트 케이스 판정은 수행하지 않습니다.

### 일회성 DUT 이미지 빌드

in-tree `tc8-dut`가 레퍼런스 Linux 펌웨어입니다. 하네스를 빌드할 때 CMake가
무조건 함께 빌드합니다:

```sh
ls build/dut/dut_service/tc8-dut    # 펌웨어 바이너리
```

임베디드 타겟으로 크로스 컴파일하려면 평소대로 CMake를 툴체인 파일로
가리키세요. `tc8-dut` 자체가 vsomeip, CommonAPI, Boost에 의존하므로 이들을
먼저 타겟용으로 빌드해 두어야 합니다.

### 실제 DUT를 향한 빠른 스모크

DUT가 와이어-전용 카테고리만 필요로 한다면(ARP / ICMPv4 / IPv4 / SOMEIPSRV
대부분), 가장 빠른 검증 경로는:

```sh
# 1. UT가 필요 없고 Linux-DUT 타협이 없는 케이스 목록.
./build/tc8-harness test --list-cases \
    --exclude-deferred --exclude-linux-known-fail \
    > /tmp/runnable.txt

# 2. 케이스를 순차적으로 실행. (인터페이스와 --expect 세트는 환경에 맞춰서.)
while read CASE_ID; do
    sudo ./build/tc8-harness test --case "$CASE_ID" -i eth1 -t 30 \
        --expect service_id=0xABCD --expect …
done < /tmp/runnable.txt
```

UT를 구현한 DUT라면 오케스트레이터의 `external` 토폴로지(`--topology
external --topology-conf`)로 전체 코퍼스를 구동하세요 — netns 프로비저닝을
건너뛰고, 물리 NIC 상의 지속 DUT를 대상으로 하며, `ip netns exec` 래퍼를
제거합니다. 형태는 single-pc 실행과 동일합니다.

## tc8-harness 임베딩 (out-of-tree OEM 케이스)

tc8-harness는 포크 없이 고정 버전 의존성으로 소비할 수 있습니다 —
FetchContent, git 서브모듈, 벤더링 스냅샷 모두 가능합니다. 두 CMake
캐시 변수가 소스 트리 밖에서 케이스를 주입합니다:

| 변수 | 의미 |
|------|------|
| `TC8_EXTRA_CASE_DIRS` | `;` 구분 디렉토리 목록. 각 디렉토리는 `tests/<case_id>/` 형태의 **신규** 케이스 서브디렉토리를 담습니다. in-tree 케이스와 이름이 충돌하면 configure 에러입니다. |
| `TC8_CASE_OVERRIDE_DIRS` | `;` 구분 디렉토리 목록. 케이스 서브디렉토리가 같은 이름의 in-tree `tests/<case_id>/`를 **대체**합니다. 일치하는 in-tree 케이스가 없으면 configure 에러입니다. |

수집된 모든 케이스의 traits 헤더는 `<case_dir>/<case_id>.h`를 먼저
찾고, 없으면 `src/sce_integration/include/sce_integration/cases/<case_id>.h`로 폴백합니다.
따라서:

- **SCXML-only 오버라이드** — `<id>.scxml`만 배치하면 in-tree traits
  (stimulus, BPF 그룹, verdict 문자열)가 재사용됩니다. DUT 동작이
  in-tree 가정과 다를 때 판정 조건만 조정하는 용도입니다.
- **전체 교체 / 신규 케이스** — `<id>.scxml` + `<id>.h`를 함께
  배치합니다. out-of-tree traits 헤더도 in-tree 케이스와 같은 include
  경로(`src/`, `include/`)를 보므로 trait 베이스, stimulus 빌더,
  `TC8_REGISTER_CASE()` 레지스트라를 그대로 재사용할 수 있습니다.

in-tree 케이스가 통과하는 donedata 감사(verdict 클래스와 role,
`observed_quiescence`의 도달·bound 규칙, 창마다 다른 이벤트 이름)는
out-of-tree 루트에도 그대로 돌릴 수 있습니다. `python3
tools/verdict_drift_audit.py --case-dir <dir>`이 그 아래의 모든
`<case_id>/<case_id>.scxml`을 감사합니다. 루트마다 플래그를 반복하고,
`.alias`만 있는 케이스는 in-tree 기계를 실행하므로 건너뜁니다.

out-of-tree 케이스가 닫힌 `BpfGroup` enum 밖의 캡처 필터가 필요하면
(예: OEM 프로토콜이 비표준 포트), traits 헤더에 optional `static
constexpr std::string_view kBpfExpression`을 선언하세요 — `kBpfGroup`
파생 필터 대신 verbatim으로 사용되어 코어 `bpf_filter` 수정이
불필요합니다. 우선순위는 `-f/--bpf` > `kBpfExpression` > `kBpfGroup`이고,
앞 둘은 libpcap에 그대로 전달되므로 커스텀 필터는 자신의 VLAN-인지를
직접 책임집니다(태그 트래픽을 매치하려면 `(X) or (vlan and (X))`로 감쌀 것).

전제 조건 자체가 DUT 제어 요청인 케이스 — 정적 ARP 항목을 설치한 뒤 DUT가
ARP Request를 보내지 않음을 판정하는 경우 — 는 그 요청에 DUT가 응답하는
동안 낸 프레임을 판정해서는 안 됩니다. 이런 케이스의 traits는 `static void
onStimulusApplied(Captured&, SM&, std::string_view name)`를 선언합니다.
이름이 붙은 awaited 요청의 OK 확인 응답이, 캡처된 프레임들 사이에서 그 응답이
놓인 바로 그 위치에 이름으로 전달되므로, 케이스는 판정 창을 정확히 거기서
엽니다(`include/tc8/stimulus_marker.h`). 확인 응답 프레임 자체는 판정에서
계속 빠지고, CLI는 이런 케이스에 한해 DUT 제어 포트를 캡처 필터에 넣습니다.
거부되었거나 응답을 듣지 못한 요청은 아무 표시도 남기지 않습니다.

in-tree `--expect` 키 집합에 없는 DUT 고유 런타임 값(배포마다 달라지는
OEM 값 — 캘리브레이션 id, OEM 서비스 카탈로그, 벤치별 주소)은, OEM
`Expected` Context가 자신의 `applyTestConfig` 오버로드에서 raw
`--expect-extra KEY=VALUE` 토큰을 읽습니다 — `TestRunner`가 모든 context
시딩에 이미 쓰는 그 ADL seam입니다:

```cpp
namespace oem {
struct OemExpectations { std::uint32_t calib_id = 0; };
inline bool applyExpectToken(std::string_view tok, OemExpectations& e) {
    /* "oem.calib_id=..."를 e에 파싱; 소비 여부 반환 */
}
inline void applyTestConfig(OemExpectations& e, const tc8::TestConfig& cfg) {
    tc8::cli::applyExpectTokens(cfg.expect_extra_tokens, e);
}
}  // namespace oem
```

`--expect`는 닫힌 in-tree 키 집합을 계속 소유하며(인식 못 하는 키는
에러 — 오타 가드), OEM 키는 별도 `--expect-extra` 채널로 타고 OEM이
자기 네임스페이스의 검증을 책임집니다. 코어 `expect_parser` 수정
불필요.

대체는 codegen 이전의 수집 단계에서 일어나므로 케이스 id당 정확히
하나의 상태머신만 링크에 도달합니다 — 레지스트리의 중복-id abort는
메커니즘이 아니라 안전망으로 남습니다.

소비자 슈퍼프로젝트 스케치:

```cmake
include(FetchContent)
FetchContent_Declare(tc8-harness
    GIT_REPOSITORY <upstream-url>
    GIT_TAG        <pinned-tag>)
set(TC8_EXTRA_CASE_DIRS    ${CMAKE_CURRENT_SOURCE_DIR}/oem_cases)
set(TC8_CASE_OVERRIDE_DIRS ${CMAKE_CURRENT_SOURCE_DIR}/oem_overrides)
FetchContent_MakeAvailable(tc8-harness)
```

```
oem-conformance/            # OEM 레포지토리
├── CMakeLists.txt          # 위 스케치
├── oem_cases/
│   └── oemx_link_01/
│       ├── oemx_link_01.scxml
│       └── oemx_link_01.h  # traits — 신규 케이스는 필수
└── oem_overrides/
    └── arp_03/
        └── arp_03.scxml    # SCXML-only — in-tree traits 재사용
```

케이스 id는 `<CATEGORY>_<digits>` 형식을 유지해야 하고(컴파일 타임
assert) 디렉토리 이름은 소문자입니다 — `OEMX_LINK_01` 같은 OEM
카테고리는 `--list-cases` 출력에서 자연스럽게 그룹핑됩니다.

스펙 커버리지 집계도 같은 방식으로 통합됩니다. 기본적으로 `--vs-spec`은
in-tree 스위트에 등록된 케이스를 `docs/spec/case_inventory.json`하고만
비교하므로 그 스위트의 OEM 확장 케이스는 `registered-but-not-in-spec`에
표시됩니다. OEM이 관리하는
인벤토리 JSON(주 파일과 동일한 `cases` 스키마)을 `--inventory-extra PATH`
(반복 가능)로 넘기면 해당 케이스들이 갭 리포트에 병합되어 in-spec으로
교차검증됩니다:

```bash
./build/tc8-harness test --list-cases --vs-spec \
    --inventory-extra oem_cases/case_inventory.json
```

인벤토리 파일 하나는 스위트 하나의 카탈로그입니다. 최상위 `"suite"`가
없는 파일은 in-tree 스위트 소속이고(`TC8_EXTRA_CASE_SUITES`의 빈 항목과
같음), 주입한 스위트의 파일은 `{"suite": "vendorx", "cases": [...]}`처럼
이름을 적습니다. 한 스위트 안에서는 case_id가 겹치면 안 되고(충돌 시
하드 에러 — `TC8_EXTRA_CASE_DIRS` 충돌 정책과 동일), 스위트가 다르면 같은
id를 써도 됩니다. 리포트는 늘 스위트 하나에 대한 것입니다:
`--suite vendorx`는 그 스위트에 등록된 케이스를 그 스위트의 카탈로그와
비교하고, 다른 스위트에 등록된 케이스는 id가 같아도 집계되지 않습니다.

override 축도 같은 식으로 풀립니다. OEM별 스킵/known-fail 정책은 여전히
OEM이 관리하는 overrides JSON을 `--inventory-overrides` 플래그로 태우면
되는데, 한정자 없는 키(`"ARP_03"`)는 in-tree 스위트의 케이스를, 한정된
키(`"vendorx:ARP_03"`, `--case`가 받는 형식)는 주입한 스위트의 케이스를
가리킵니다. 주입한 스위트의 같은 id 케이스는 in-tree 축을 하나도 물려받지
않습니다 — 스티뮬러스 override도, DUT flavor도, known-fail 면제도.
한정된 키는 인벤토리에 있는 케이스에만 적용되므로, 주입한 스위트의
overrides를 넘기는 곳에서는 그 스위트의 카탈로그도 `--inventory-extra`로
함께 넘겨야 합니다. `tc8-orchestrator`는 두 플래그를 모두 받아 인벤토리를
읽는 모든 하네스 호출에 전달합니다.

### 케이스 별칭 — 주입한 id가 곧 in-tree 케이스인 경우

「새 케이스」와 「대체한 케이스」 옆의 세 번째 관계입니다. 주입한 스위트의
id가 새 테스트도, 고친 테스트도 아니고, in-tree 케이스를 주입한 스위트의
이름으로 보고하는 것입니다. 케이스 디렉터리에는 파일 하나만 둡니다:

```
oem_cases/                  # 기본이 아닌 스위트를 가진 TC8_EXTRA_CASE_DIRS 루트
└── oemx_tcp_04/
    └── oemx_tcp_04.alias   # 토큰 하나: tc8:TCP_BASICS_04  (# 주석 허용)
```

별칭 id는 디렉터리 이름을 대문자로 바꾼 것입니다(`OEMX_TCP_04`). configure는
기본 스위트 안의 별칭, in-tree 케이스가 아닌 대상, 포인터 옆의 다른 파일을
거부합니다. 실행 시 `oemx:OEMX_TCP_04`는 in-tree 상태 기계와 in-tree traits로
돌고, `--list-cases`는 `[alias of TCP_BASICS_04, surface <digest>]`를
붙이며, 실행 출력의 `alias_of :` 줄이 판정을 낸 대상을 밝힙니다.

digest는 대상이 무엇으로 실행되는지를 담습니다. traits(topology, 캡처 필터,
capability, 제어 채널 역할)와 아래 표의 실행 축이 들어가고, SCXML 본문과
산문은 일부러 뺍니다 — 동작을 바꾸지 않는 수정에도 바뀌기 때문입니다.
검토한 값을 포인터 파일 둘째 줄 `surface <digest>`로 고정해 두면, 하네스를
올린 뒤 대상이 바뀐 별칭은 `surface CHANGED: pinned …, now …`로 나열되고 실행
때 경고가 찍힙니다. 바뀐 것을 알릴 뿐 막지는 않습니다.

인벤토리 축은 각 축이 무엇을 기술하느냐로 나뉩니다:

| 축 | 해석 기준 |
|----|-----------|
| `expect_overrides`, 음성 행, `vsomeip_cfg`/`vsomeip_env`, `timing_serial`, `requires_secondary_iface` | **대상** — 별칭은 대상의 스티뮬러스를 대상의 DUT 배치에 대해 돌린다. 아니면 같은 테스트가 아니다 |
| section, `expected`, `platform_known_fail` | 별칭 **자신의** 카탈로그 항목 — 한 플랫폼에서 잰 편차가 다른 플랫폼의 행을 면제하면 안 된다 |

별칭 자신의 overrides 항목이 실행 축을 선언하면 인벤토리를 읽는 모든 경로가
거부합니다. 그 선언은 무시될 것이기 때문입니다. 대상에 선언하거나, 케이스가
다르다면 변형으로 작성하십시오.

⚠ **별칭은 대상이 답하는 질문과 정확히 같은 질문을 해야 합니다.** 여러
반복을 도는 대상 중 반복 하나만 가리키는 id는 별칭이 아닙니다. 대상의
단계는 차례로 돌고 pass가 아닌 final 하나가 케이스를 끝내므로, 앞 단계의
실패가 뒤 단계만 물은 id를 빨갛게 만듭니다. 그런 id는 문서로 대응시키십시오
— 「`tc8:<id>`의 N단계가 다룬다」. 대상의 `pass`는 그대로 인용하고, pass가
아닌 판정은 그 final이 해당 단계를 이름으로 밝힐 때만 인용합니다.
`examples/demo-suite`에 CI가 빌드하고 검사하는 별칭 두 개가 있습니다.

### IEEE 802.1Q VLAN 태깅

TC8 v3.0에는 VLAN 케이스가 없지만, 차량 이더넷 OEM 프로파일은 흔히
트래픽을 태깅합니다(AUTOSAR `EthIf`). 하네스는 코어 수정 없이 단일
태그(C-TAG, TPID 0x8100) 프레임을 관측·주입할 수 있도록 엔드투엔드로
VLAN-투명합니다:

- **관측** — 디서가 프레임당 한 번 태그를 디코드하여 모든 L2 프레임 변종
  (`ArpFrame`/`Ipv4Frame`/`Icmpv4Frame`/`UdpFrame`/`Dhcpv4Frame`/`TcpFrame`)에
  `Dot1QTag vlan` 필드로 노출합니다. out-of-tree 케이스의 `cpp:` cond가
  `frame.vlan.present`/`frame.vlan.vid`/`frame.vlan.pcp`를 읽습니다. 내부
  프로토콜은 태그 유무와 무관하게 디코드됩니다(Ethernet 디코더가 태그 하나와 그 뒤의
  타입을 읽음, `include/tc8/wire/ethernet_frame.h`).
- **주입** — `tc8::stimulus::withDot1QTag(frame, pcp, dei, vid)`가 빌드된
  이더넷 프레임에 태그를 splice하며 `sendRawEthernet`과 그대로 합성됩니다.
  와이어 레이아웃은 디코더와 공유되고(`include/tc8/protocol_frames/dot1q_tag.h`)
  라운드트립 유닛 테스트로 핀됩니다.
- **캡처 필터** — 모든 `BpfGroup` 필터가 `(<expr>) or (vlan and (<expr>))`로
  감싸져, 태그된 프레임이 커널 BPF에서 조용히 누락되지 않습니다(plain 술어는
  태그가 시프트하는 고정 오프셋에서 L3 필드를 읽음). `-f/--bpf` override는
  verbatim 전달되며 재래핑되지 않습니다.
- **토폴로지** — 오케스트레이터의 `netns.rs` `Vlan`(802.1Q) 브랜치가 VLAN
  프로필이 설정되면 VLAN 서브인터페이스를 쌓고 L3를 그 위에 둡니다. 하네스는
  **bare veth**에서 캡처하여 태그가 보이도록 유지하고
  (서브인터페이스에서의 libpcap은 커널이 태그를 벗긴 것을 봄), 커널-소켓
  stimulus와 DUT egress는 주소가 서브인터페이스에 있으므로 태깅됩니다.

실 NIC에서는 RX VLAN offload를 끄세요(`ethtool -K <dev> rxvlan off`). 그래야
태그가 패킷 메타데이터로 벗겨지지 않고 in-band로 libpcap에 도달합니다.

## CI

`.github/workflows/` 아래 두 워크플로가 테스트 매트릭스의 직교 슬라이스를
담당하고, 세 번째가 빌드 환경을 배포하며, 네 번째가 워크플로 파일 자체를 지킵니다:

| 워크플로                 | runner                  | 범위                                                                                                                       |
| ------------------------ | ----------------------- | -------------------------------------------------------------------------------------------------------------------------- |
| `build-test.yml`         | `ubuntu-24.04` (hosted) | [빌드 환경](#빌드-환경) 안에서(`scripts/tc8-env`): mock DUT 를 포함한 `cmake build` → `ctest` → 게이트들 → `--list-cases --vs-spec` 드리프트 게이트. 옆의 작업이 `scripts/tc8-env image check` 로 `nix/image.lock` 이 트리와 맞는지 검사 |
| `smoke-test.yml`         | self-hosted `[netns]`   | 빌드 환경 안에서: 하네스 빌드 → 오케스트레이터 빌드(`cd dut/env/orchestrator && cargo build`) → `ctest` → privileged 컨테이너의 와이어 레인(`scripts/tc8-env --privileged`: 정상 + `--negative`, 토폴로지, lwIP, testability 체크) |
| `env-image.yml`          | `ubuntu-24.04` (hosted) | `main` 에서: 새 레시피의 빌드 환경 이미지와 그 소스를 배포 (`scripts/tc8-env image publish`) |
| `workflow-hygiene.yml`   | `ubuntu-22.04` (hosted) | `tools/workflow_runner_audit.py` — self-hosted runner 트리거 게이트(아래); `.github/workflows/` 변경 시마다 실행 |

모든 작업이 단계를 빌드 환경 이미지 안에서 실행하므로 runner 에 아무것도 설치하지
않습니다. SOME/IP 스택, 생성기, sce-codegen 은 이미지에 들어 있고, 그 재료가 바뀌면
이미지의 레시피도 바뀝니다.

### Self-hosted runner (`[netns]` 라벨)

와이어 레인(smoke-test, lwip-sweep, pcap-refresh)은 네트워크 네임스페이스, veth 페어,
tap 장치를 만들고 그 위에서 캡처하므로 root 와 `CAP_NET_ADMIN`/`CAP_NET_RAW` 가
필요합니다. GitHub-hosted runner 는 이를 제공하지 못합니다. 이 레인들은
[빌드 환경](#빌드-환경) 이미지 안에서 privileged 컨테이너로 돌므로
(`scripts/tc8-env --privileged`) 호스트에는 Docker 만 있으면 됩니다. 호스트별로 한 번
self-hosted runner 를 준비합니다:

```bash
# 1. actions runner 설치 (GitHub 공식 문서 기준), [self-hosted, netns] 라벨로 등록
# 2. Docker Engine 을 설치하고 runner 계정이 그 데몬을 쓰게 함:
sudo usermod -aG docker <runner-account>
# 3. `sudo systemctl enable --now actions.runner.<owner>-<repo>.<runner-name>.service`
#    (2단계 뒤에는 서비스가 새 그룹을 보도록 재시작)
```

데몬은 rootful 이어야 합니다. 레인은 들어가는 네트워크 네임스페이스마다 sysfs 를
마운트하는데(`run-isolated.sh`, `ip netns exec`), rootless 데몬의 컨테이너에서는
커널이 그 마운트를 거부합니다. 컨테이너의 `/sys` 가 호스트의 것이고, 새 마운트가
드러낼 하위 마운트가 그 위에 묶여 있기 때문입니다("Mount too revealing"). `docker`
그룹은 호스트의 root 와 같고, 레인은 어차피 그 권한이 필요합니다. 2026-12-21 까지
레인이 거쳐 가던 sudoers 항목을 이것이 대신합니다. privileged 컨테이너가 트리에 쓰는
파일은 root 소유이므로, 각 워크플로는 로그 디렉터리를 runner 계정으로 먼저 만들어
`git clean` 이 레인이 남긴 것을 지울 수 있게 합니다.

#### Runner 트리거 게이트

이 호스트는 스위트를 root + `CAP_NET_ADMIN`으로 돌리므로, 어떤 이벤트가
여기에 도달할 수 있는가는 취향이 아니라 보안 속성입니다.
`tools/workflow_runner_audit.py`가 이를 강제합니다: **GitHub-hosted runner임이
정적으로 증명되지 않는 job은 저장소 write 권한이 있어야 발생시킬 수 있는
이벤트로만 트리거될 수 있다** — `push`, `workflow_dispatch`, `schedule`.
`smoke-test.yml` · `lwip-sweep.yml` · `pcap-refresh.yml`에 `pull_request:`,
`pull_request_target:`, `issue_comment:`, 또는 연쇄된 `workflow_run:`을
추가하면 이제 커밋이 실패합니다. 이 규칙은 그동안 해당 파일 상단의 주석으로만
존재했고, 주석은 아무것도 막지 못했습니다.

검사는 의도적으로 fail-closed라서, `self-hosted` 문자열 grep이 놓치는 변형도
잡습니다: 커스텀 라벨만으로 지정한 runner(`runs-on: netns`), 정적 해석이
불가능한 `runs-on:`(`${{ inputs.runner }}`, `fromJSON` 매트릭스, runner
`group:`), 매트릭스 축에 숨은 self-hosted 값, 그리고 호출자가 외부 트리거를
가진 재사용 워크플로 안의 self-hosted job. 게이트가 아직 모르는
GitHub-hosted 이미지 계열은 통과가 아니라 실패하며, 그때
`HOSTED_LABEL_RE`에 추가하면 됩니다.

`.githooks/pre-commit`(작성 시점 차단)과 `workflow-hygiene.yml`에서 돌고,
후자는 `.github/workflows/` 아래 변경마다 트리거됩니다 — `build-test.yml`의
스텝으로 넣지 않은 것은 의도적입니다. 그 워크플로의 `paths-ignore`는
`pcap-refresh.yml`만 건드리는 푸시를 건너뛰기 때문입니다. CI는 스캔 전에
`--self-test`를 먼저 돌립니다. 분석기가 깨진 채로 통과한 스캔은 공허한
green이기 때문입니다.

범위는 분명히 해둡니다: 이것은 메인테이너 측 드리프트, `--no-verify`,
웹 에디터 커밋을 막는 래칫이지, 실제 공격자의 첫 PR에 대한 방어가 아닙니다.
나쁜 트리거를 추가한 fork PR이 실행 허가까지 받으면, 게이트가 빨개지는 바로
그 이벤트에서 self-hosted job도 함께 돌고, 빨간 게이트는 이미 실행된 코드를
되돌리지 못합니다. 그 경우의 통제 수단은 저장소 Actions 설정의
*Require approval for all external collaborators*입니다.

하네스의 스펙 커버리지 게이트(`--list-cases --vs-spec --strict`)는
`build-test.yml`에서 동작합니다. 추후 세션에 큐잉된 ~235개 §4.6 UDP /
§5 SOMEIP 케이스 때문에 지금은 비-0 종료를 내며, 팀이 게이트를 hard로
넘길 때까지 CI 스텝은 `continue-on-error: true`로 감싸져 있습니다.
Wall-time 이연 케이스(`TCP_RETRANSMISSION_TO_08/_09`)는 이미
`docs/spec/inventory_overrides.json`을 통해 필터됩니다.

## 라이선스

`tc8-harness`는 [Apache License 2.0](LICENSE) 아래 라이선스됩니다.

서드파티 컴포넌트는 자체 라이선스로 트리 내에 포함됩니다:

| 컴포넌트 | 위치 | 라이선스 |
| --------- | ---- | -------- |
| SCE (SCXML Core Engine) | `third_party/sce/` | AGPL-3.0-only WITH SCE-Linking-Exception OR SCE-Commercial (`third_party/sce/LICENSE*`); [LICENSE-SCE-GRANT.md](LICENSE-SCE-GRANT.md) 참고 |
| pugixml (SCE 경유 vendored) | `third_party/sce/third_party/pugixml/` | MIT (`LICENSE.md`) |
| nlohmann/json (SCE 경유 vendored) | `third_party/sce/third_party/nlohmann_json/` | MIT (`third_party/sce/LICENSE-THIRD-PARTY.md`로 커버) |
| CLI11 | `third_party/CLI11/` | BSD-3-Clause (`LICENSE`) |
| vsomeip (서브모듈) | `third_party/vsomeip/` | MPL-2.0 (`third_party/vsomeip/LICENSE`); `patches/vsomeip/`의 하네스 패치는 MPL-2.0 상속 유지 |

`tc8-harness`는 케이스를 만들고 실행하는 데 SCE를 사용하며, `tc8-harness` 위에
만든 프로젝트도 같은 방식으로 사용합니다. [LICENSE-SCE-GRANT.md](LICENSE-SCE-GRANT.md)는
SCE 저작권자가 별도로 내는 허가문으로, 그 프로젝트들이 `tc8-harness`를 통해
SCE를 쓰는 데 라이선스 문제가 없게 합니다. 위 Apache License 2.0의 일부가 아니며,
`tc8-harness` 밖에서 쓰는 SCE나 수정한 SCE에는 적용되지 않습니다.

런타임 의존성(libpcap, libtins, Boost, CommonAPI)은 시스템에서 링크되거나
`scripts/setup-vsomeip.sh` + build-test 워크플로가 upstream 소스에서
빌드합니다. 라이선스는 각 프로젝트를 확인하세요.
