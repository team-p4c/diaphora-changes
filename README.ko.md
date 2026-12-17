# diaphora-changes

[English](README.md)

diaphora-changes는 [Diaphora](https://github.com/joxeankoret/diaphora)로 diff한 뒤
코드가 바뀐 함수만 골라, 패치가 더하거나 뺀 호출, 전역 변수, 문자열, 상수를
보여 줍니다. IDA 플러그인이나 CLI로 쓰고, Diaphora 데이터베이스는 읽기만 합니다.
Diaphora 프로젝트의 일부는 아닙니다.

![예제 패치의 HTML 보고서](docs/report.png)

## 설치

플러그인에는 IDA 9와 Diaphora 3.4가 필요합니다. IDA 플러그인 폴더에 저장소를
clone하세요.

```sh
git clone https://github.com/team-p4c/diaphora-changes ~/.idapro/plugins/diaphora-changes
```

CLI는 파일 하나이고 Python 3.9 이상만 있으면 됩니다. `python3 diaphora_changes.py`로
실행하거나 `pipx install .`로 설치하세요.

## 사용법

IDA에서 Diaphora 결과를 불러온 뒤 `Ctrl+Shift+B`를 누릅니다. macOS에서도
Control입니다. `--preset tiny` 같은 필터 옵션을 입력하거나, 비워 두면 바뀐 함수를
모두 보여 줍니다. 목록에서 의사코드 diff 같은 Diaphora 오른쪽 클릭 메뉴를 그대로
쓸 수 있습니다.

명령줄에서는 이렇게 씁니다.

```sh
diaphora-changes results.diaphora
diaphora-changes results.diaphora --preset tiny --evidence 'lock|len'
diaphora-changes results.diaphora --format html --output report.html
```

[`examples/patchdemo/patchdemo.c`](examples/patchdemo/patchdemo.c)의 두 빌드를
비교한 결과입니다.

```console
$ diaphora-changes results.diaphora
#  type     ratio  BBlocks L->R  delta  delta%  function       evidence
-  -------  -----  ------------  -----  ------  -------------  ---------------------------------------------------------------------------------------
1  partial  0.374  1->4          +3     75.0%   _update_entry  +_pthread_mutex_lock +_pthread_mutex_unlock +_table_lock edges 0->6 insns 1->13 cc 1->4
2  partial  0.746  3->6          +3     50.0%   _parse_header  +_report_error +"bad payload length" edges 4->12 insns 18->28 cc 3->8
3  partial  0.983  3->3          +0     0.0%    _type_name     +_type_name.names
4  partial  0.991  5->5          +0     0.0%    _main          +_type_name.names +_update_entry insns 47->52
```

패치는 `update_entry`에 락을, `parse_header`에 길이 검사를 더했습니다. `+` 항목은
새 빌드에만, `-` 항목은 옛 빌드에만 있습니다.

자주 쓰는 옵션입니다.

| 옵션 | 효과 |
|---|---|
| `--preset tiny` | 작은 패치만. 비율 0.9 이상, 바뀐 블록 3개 이하 |
| `--evidence REGEX` | 더하거나 뺀 항목이 정규식에 맞는 함수만 |
| `--name REGEX` | 이름이 정규식에 맞는 함수만 |
| `--delta-sign up` | 블록이 늘어난 함수만 |
| `--format csv\|json\|html` | 출력 형식. 기본은 표 |

나머지는 `diaphora-changes --help`로 볼 수 있습니다.

## 선택 매칭 스크립트

`hooks/symbol_aware_hooks.py`는 kext나 드라이버처럼 함수 심볼이 남아 있는
바이너리용 Diaphora 프로젝트 스크립트입니다. 두 데이터베이스에 각각 한 번씩만
나오는 같은 이름의 함수를 짝짓고, 실제 심볼 이름이 서로 다른 두 함수의 매치는
거부합니다. 매칭 품질에 주는 효과는 아직 측정하지 않았습니다.

Diaphora 창의 "Project specific rules"에서 "Python script"를 이 파일로 지정하고
"Ignore all function names"를 켠 뒤 새 diff를 시작하세요. 이 옵션을 켜야
Diaphora 자체의 같은 이름 매칭 대신 이 스크립트의 더 엄격한 규칙이 적용됩니다.
IDA 안에서 스크립트로 diff할 때는 `DIAPHORA_PROJECT_SCRIPT`를 이 파일 경로로,
`DIAPHORA_IGNORE_ALL_NAMES`를 `1`로 지정하세요.

## 한계

- 목록에 나온 함수는 의사코드로 확인할 후보이지, 수정의 증거가 아닙니다.
- 블록, 명령어, 간선 개수가 그대로이고 새 호출, 문자열, 상수도 없는 변화는 놓칩니다.
- Diaphora가 0x1000보다 작은 상수를 무시하므로, 작은 숫자가 바뀐 것은 보이지 않습니다.

zlib 1.2.12와 1.2.13을 비교했을 때, 어셈블리가 바뀐 함수 17개 중 16개를 찾았고
바뀌지 않은 함수는 하나도 올리지 않았습니다.

## 테스트

```sh
python3 -m unittest discover -s tests
```

## 라이선스

Diaphora와 같은 AGPL-3.0-or-later입니다.
