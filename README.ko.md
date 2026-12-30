<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/brand/hero-dark.svg">
  <img src=".github/brand/hero-light.svg" alt="thermo-core. 미래를 몰래 읽는 백테스트 버그를 잡아냄. 지금을 뜻하는 세로선 왼쪽에 꽉 찬 과거 막대, 오른쪽에 흐린 미래 막대가 있고, 미래 막대 하나에서 호박색 화살이 과거로 거꾸로 넘어옴." width="100%">
</picture>

# thermo-core

[![CI](https://github.com/wndi1130-dot/thermo-core/actions/workflows/ci.yml/badge.svg)](https://github.com/wndi1130-dot/thermo-core/actions/workflows/ci.yml)

백테스트 성적이 너무 좋으면 대개 어느 한 줄이 내일 가격을 몰래 읽고 있음. 그 결과를 믿기 전에 잡아내려고 `thermo-referee`를 만들었음. 파이썬 스크립트와 주피터 노트북에서 미래 정보 누수(look-ahead) 버그 12가지를 찾고, 결정마다 그때 이미 공개된 데이터만 썼는지 따짐. 그다음 순차 통계 검정을 돌려서 수익률이 정말 버틸 때만 통과시킴. CLI는 안전한 Rust로 짰고 파이썬 래퍼는 의존성이 없음.

[v0.3.0 내려받기](https://github.com/wndi1130-dot/thermo-core/releases/tag/v0.3.0) · [10년 ETF 실험](docs/LOOKAHEAD_ILLUSION_BENCHMARK.md) · [오픈소스 저장소 4곳 점검](docs/REAL_WORLD_REPO_AUDIT.md) · [English](README.md)

## 잡아낸 것

흔한 누수 버그 6가지를 골라 작은 백테스트로 두 번씩 짰음. 하나는 버그가 든 판, 하나는 고친 판임. 스크립트 12개 모두 미국 ETF 14종의 2015~2024년 일봉(거래일 2,516일)에 돌렸고, 거래 비용은 회전율 1단위당 5bp로 잡았음.

| 버그 (종목) | 버그 든 판 샤프 | 고친 판 샤프 | 최대 e-value, 버그 → 수정 |
|---|---:|---:|---|
| 같은 봉 종가를 시차 없이 씀 (SPY) | +8.39 | -0.74 | 10^41.42 → 1.17 |
| 가운데 맞춘 20일 이동평균 (SPY) | +2.51 | +0.23 | 10^10.30 → 1.10 |
| 빠진 봉을 뒤 값으로 채움 (QQQ) | +2.57 | +0.00 | 10^5.67 → 1.00 |

버그 든 판 6개 중 4개가 e-value 검정(기준 20)을 통과해 버렸는데, 그 한 줄만 고치니 넷 다 1.17 이하로 떨어졌음. `thermo-referee scan`은 버그 든 스크립트 6개를 모두 잡았고 고친 6개는 하나도 걸지 않았음. 전체 표와 방법은 [실험 문서](docs/LOOKAHEAD_ILLUSION_BENCHMARK.md)에 있음.

공개 퀀트 저장소 네 곳(FinRL, backtesting.py, vectorbt, quantstats)에도 돌려 봤음. Windows x86-64 릴리스 빌드로 113,595줄을 778.3ms에 읽었고 실제 누수도 나왔음. 예를 들어 FinRL 예제 노트북 하나는 2011~2022년 전체 데이터로 스케일러를 맞춘 다음에야 학습·시험 구간을 나눔. 찾은 것은 하나하나 눈으로 확인했고 [점검 문서](docs/REAL_WORLD_REPO_AUDIT.md)에 줄 번호까지 적어 둠.

## 시작하는 법

Linux x86-64, macOS arm64, Windows x86-64용 파일은 [v0.3.0 릴리스](https://github.com/wndi1130-dot/thermo-core/releases/tag/v0.3.0)에 있음. 파이썬 휠은 Python 3.10 이상이 있어야 하고, 네이티브 CLI가 같이 들어 있어서 Rust가 없어도 됨.

```bash
# 릴리스 페이지에서 내 OS에 맞는 휠을 고름. 아래는 Linux 예시
pip install https://github.com/wndi1130-dot/thermo-core/releases/download/v0.3.0/thermo_referee-0.3.0-py3-none-manylinux2014_x86_64.manylinux_2_17_x86_64.whl
```

Cargo로 CLI를 직접 빌드해도 됨(워크스페이스는 Rust edition 2024를 씀).

```bash
cargo install --git https://github.com/wndi1130-dot/thermo-core --tag v0.3.0 thermo-referee
```

스크립트나 노트북 하나만 넣어도 되고 폴더를 통째로 넘겨도 됨. 종료 코드 2는 누수가 있다는 뜻이고 0은 깨끗하다는 뜻임. 아래 `examples/` 경로를 쓰려면 이 저장소를 clone해 둬야 함.

```bash
thermo-referee scan examples/lookahead_illusion
thermo-referee scan examples/lookahead_illusion --format sarif > referee.sarif

# 시점 추적 기록 검사: CPI 수정치 백테스트의 누수 판과 깨끗한 판
python crates/thermo-referee/examples/emit_macro_revision_trace.py --mode leaky | thermo-referee check - --json
python crates/thermo-referee/examples/emit_macro_revision_trace.py --mode pit   | thermo-referee check - --json

# 내장 예제와 CPU 벤치마크
thermo-referee demo
thermo-referee bench --days 1000 --features 20 --runs 11
```

파이썬에서는 이렇게 씀.

```python
import thermo_referee

code, report = thermo_referee.scan("examples/lookahead_illusion")

# 블랙박스 검사: 미래 행만 흔들어 보고 과거 출력이 바뀌는지 봄
probe = thermo_referee.probe_causality(my_strategy_fn, df)
assert probe.verdict == "PASS", probe.reason
```

커밋할 때마다 막고 싶으면 `.pre-commit-config.yaml`에 훅을 넣음.

```yaml
repos:
  - repo: https://github.com/wndi1130-dot/thermo-core
    rev: v0.3.0
    hooks:
      - id: thermo-referee-scan
```

GitHub Code Scanning에 SARIF를 올리는 Actions 예시도 실험 문서에 있음.

## 돌아가는 방식

단계마다 보는 대상이 다름. `scan`은 코드를 돌리지 않고 소스만 읽음. `probe_causality`는 함수를 실제로 돌리면서 미래 행만 바꿔 보고 과거 쪽 결과가 움직이는지 봄. `check`는 데이터 공개 시점과 결정 시점을 잇는 그래프를 받아서, 마감 시각 뒤에 나온 데이터를 쓴 결정을 찾아냄. `gate`와 `ebh`는 수익률에 e-value 검정(Ramdas 외 2023, Waudby-Smith & Ramdas 2024)을 돌리고, 후보가 많을 때 거짓 발견 비율(FDR)을 묶어 둠(Wang & Ramdas 2022). 규칙 목록은 [실험 문서](docs/LOOKAHEAD_ILLUSION_BENCHMARK.md#4-static-rule-catalog-tr001tr012)에 있음.

워크스페이스에는 사전등록 장부를 한 번만 쓰게 지켜 주는 Rust 라이브러리 `thermo-custodian`도 들어 있음. 내 프로세스 안에서 도는 라이브러리라서 OS 샌드박스 역할은 못 하고, 실제 매매를 돌리는 엔진도 아님.

## 못 하는 것

- `scan`은 파일 하나 안의 패턴만 보고 파이썬을 실행하지 않음. 함수를 건너가는 별칭, C 확장, 바깥 빈티지 데이터베이스를 거치면 놓칠 수 있어서 런타임 추적(`python/thermo_pit.py` → `thermo-referee check -`)과 같이 쓰는 게 맞음.
- `gate`의 보장은 데이터를 보기 전에 정한 하한 `b` 밑으로 수익률이 떨어지지 않고, 귀무가설에서 과거가 주어졌을 때 기대 수익이 0 이하일 때만 성립함. 하한을 어기면 바로 불합격 처리함. 유한한 표본에서 위반이 안 보였다고 해서 하한이 맞다고 증명되는 건 아님.
- PnL을 넣어 검사하면 `probe_causality`는 같은 봉 체결을 못 봄. 그건 정적 규칙 `TR006`이 잡거나, 시차를 주기 전의 신호를 넣어 검사하면 됨.
- 실험용 스크립트 여섯 개는 누수가 결과를 얼마나 비트는지 보여 주려고 만든 것임. 매매 전략이 아님.

## 더 볼 것

- [docs/LOOKAHEAD_ILLUSION_BENCHMARK.md](docs/LOOKAHEAD_ILLUSION_BENCHMARK.md): 버그 6가지 전체, 규칙 목록, SARIF 설정
- [docs/REAL_WORLD_REPO_AUDIT.md](docs/REAL_WORLD_REPO_AUDIT.md): 공개 저장소 네 곳에서 찾은 누수, 줄 번호까지
- [docs/PROJECT_DETAILS.md](docs/PROJECT_DETAILS.md): 예전 README에 있던 엔지니어링 점검표와 저장소 지도
- [docs/FALSIFICATION_REPORT_V6_V9.md](docs/FALSIFICATION_REPORT_V6_V9.md): v6~v9 시장 간 반증 보고서
- [crates/thermo-referee/README.md](crates/thermo-referee/README.md): CLI 옵션과 Rust 라이브러리 사용법
- [CHANGELOG.md](CHANGELOG.md)

## 라이선스

MIT. [LICENSE](LICENSE) 참고.

<sub>[귀제비](https://wndi1130-dot.github.io/)가 만들었음</sub>
