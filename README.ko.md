# diaphora-changes

[English](README.md)

diaphora-changes는 [Diaphora](https://github.com/joxeankoret/diaphora)로 diff한 뒤
코드가 바뀐 함수만 골라, 패치가 더하거나 뺀 호출, 전역 변수, 문자열, 상수, 비교
명령, 분기 조건을 보여 줍니다. 보안 수정에서 자주 보이는 신호로 순위도 매깁니다.
IDA 플러그인이나 CLI로 쓰고, Diaphora 데이터베이스는 읽기만 합니다. Diaphora
프로젝트의 일부는 아닙니다.

![예제 패치의 HTML 보고서](docs/report.png)

## 설치

플러그인에는 IDA 9와 Diaphora 3.4 이상이 필요합니다. Diaphora 3.5.1에서
확인했습니다. IDA 플러그인 폴더에 저장소를 clone하세요.

```sh
git clone https://github.com/team-p4c/diaphora-changes ~/.idapro/plugins/diaphora-changes
```

CLI는 파일 하나이고 Python 3.9 이상만 있으면 됩니다. `python3 diaphora_changes.py`로
실행하거나 `pipx install .`로 설치하세요.

## 사용법

IDA에서 Diaphora 결과를 불러온 뒤 `Ctrl+Shift+B`를 누릅니다. macOS에서도
Control입니다. `--preset tiny` 같은 필터 옵션을 입력하거나, 비워 두면 바뀐 함수를
모두 보여 줍니다. 목록에서 Diaphora 오른쪽 클릭 메뉴를 그대로 쓸 수 있고, 모든
diff 명령이 옛 빌드를 왼쪽에 둡니다.

명령줄에서는 이렇게 씁니다.

```sh
diaphora-changes results.diaphora
diaphora-changes results.diaphora --format html --output report.html
diaphora-changes results.diaphora --format md --max-hunk-lines 60 > triage.md
```

[`examples/patchdemo/patchdemo.c`](examples/patchdemo/patchdemo.c)의 두 빌드를
비교한 결과입니다.

```console
$ diaphora-changes results.diaphora
1.0 -> 1.1 (auto: 1.0 is older than 1.1)
#  score  type     ratio  BBlocks L->R  delta  function       evidence                                                                why
1  6.0    partial  0.385  1->4          +3     _update_entry  +_pthread_mutex_lock +_pthread_mutex_unlock +_table_lock +cmp 0x3f ...  adds locking; adds compare cmp 0x3f
2  5.0    partial  0.746  3->6          +3     _parse_header  +_report_error +"bad payload length" +cmp 0x100 +cmp reg -cmp 0x3 ...   adds error path; adds compare cmp 0x100, cmp reg
3  4.0    partial  0.935  3->3          +0     _read_slot     cc le->ls (signed->unsigned)                                            signedness change
4  1.0    partial  0.983  3->3          +0     _type_name     +_type_name.names
5  1.0    partial  0.990  5->5          +0     _main          +_type_name.names -_dump_packet insns 60->58
6  0.1    removed  0.000  1->0          -1     _dump_packet   -_fprintf -"dump: type %u, %u bytes\n"                                  removed function
7  0.1    new      0.000  0->1          +1     _report_error  +_fprintf +_type_name.names +"error: %s (%u)\n"                         new function
```

여기서는 일부 열을 줄였습니다. 패치는 `update_entry`에 락을, `parse_header`에 길이
검사를, `read_slot`에 부호 없는 범위 검사를 더했습니다. 마지막 함수는 블록,
명령어, 간선 개수가 모두 그대로여서 어셈블리에서만 드러납니다. `+` 항목은 새
빌드에만, `-` 항목은 옛 빌드에만 있습니다.

## 근거로 보여 주는 것

- 더하거나 뺀 호출, 전역 변수, 문자열, 상수. IOReturn 코드에는 이름을 붙입니다.
- `+cmp 0x100`처럼 즉시값을 포함한 비교 명령. 0x1000보다 작은 값도 보입니다.
- `cc le->ls (signed->unsigned)`처럼 종류가 바뀐 분기 조건.
- 명령어, 간선, 순환 복잡도, 루프 개수.
- 어셈블리만 바뀐 함수의 `asm only` 표시와, 목록 끝의 새 함수와 사라진 함수.

점수는 락, 검증 호출, 오류 코드, 메모리 초기화, 비교 명령, 부호 변경이 더해지면
올라가고, why 열이 그 신호를 적습니다. 크게 다시 쓴 함수는 점수가 깎입니다.
`--sort suspicious`는 예전처럼 블록 차이 순으로 정렬합니다.

자주 쓰는 옵션입니다.

| 옵션 | 효과 |
|---|---|
| `--preset tiny` | 작은 패치만. 비율 0.9 이상, 바뀐 블록 3개 이하 |
| `--evidence REGEX` | 더하거나 뺀 항목이 정규식에 맞는 함수만 |
| `--name REGEX` | 이름이 정규식에 맞는 함수만 |
| `--types new,removed` | 새로 생기거나 사라진 함수만 |
| `--format csv\|json\|html\|md` | 출력 형식. 기본은 표 |

`--order auto`는 폴더나 파일 이름에 `26.2`, `24B83` 같은 버전이 있으면 옛 빌드를
왼쪽에 두고, 그 이유를 stderr에 씁니다. HTML 보고서에는 함수마다 의사코드 diff와
검토 체크박스가 있습니다. Markdown 보고서는 이슈나 LLM 분류에 쓰기 좋습니다.
나머지 옵션은 `diaphora-changes --help`로 볼 수 있습니다.

## 선택 매칭 스크립트

`hooks/symbol_aware_hooks.py`는 kext나 드라이버처럼 함수 심볼이 남아 있는
바이너리용 Diaphora 프로젝트 스크립트입니다. 두 데이터베이스에 각각 한 번씩만
나오는 같은 이름의 함수를 짝짓고, 실제 심볼 이름이 서로 다른 두 함수의 매치는
거부합니다. C++ 시그니처, `.cold.1` 같은 최적화 접미사, Objective-C 카테고리만
다른 이름은 같은 함수로 봅니다. 거부한 짝은 primary export 옆에
`*-rejected-matches.tsv`로 남깁니다. Diaphora 기본 패치 diff 스크립트도 함께 실행해서
"Interesting matches" 목록이 그대로 나옵니다. 매칭 품질에 주는 효과는 아직 측정하지
않았습니다.

Diaphora 창의 "Project specific rules"에서 "Python script"를 이 파일로 지정하고
"Ignore all function names"를 켠 뒤 새 diff를 시작하세요. pip으로 설치했다면
`diaphora-changes --hook-path`가 파일 위치를 알려 줍니다. IDA 안에서 스크립트로
diff할 때는 `DIAPHORA_PROJECT_SCRIPT`를 이 파일 경로로,
`DIAPHORA_IGNORE_ALL_NAMES`를 `1`로 지정하세요.

## 한계

- 목록에 나온 함수는 의사코드로 확인할 후보이지, 수정의 증거가 아닙니다.
  점수도 휴리스틱입니다.
- 어셈블리가 없는 export에서는 비교 명령과 분기 조건 변화가 보이지 않습니다.

zlib 1.2.12와 1.2.13을 비교했을 때, 0.1.0 버전은 어셈블리가 바뀐 함수 17개 중
16개를 찾았고 바뀌지 않은 함수는 하나도 올리지 않았습니다.

## 테스트

```sh
python3 -m unittest discover -s tests
```

## 라이선스

Diaphora와 같은 AGPL-3.0-or-later입니다.
