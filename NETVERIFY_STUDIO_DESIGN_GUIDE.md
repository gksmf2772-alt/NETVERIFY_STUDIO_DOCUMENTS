# NetVerify Studio(가칭) UX/UI 디자인 기준서

> 문서 버전: **v1.2 Lab Baseline**  
> 조사 기준일: 2026-07-29  
> 대상: Windows 11, PySide6/Qt Widgets 기반 데스크톱 애플리케이션  
> 기능 범위: SSH/Telnet, Syslog, SNMP, Flow, NETCONF, FTP/TFTP, NTP, RADIUS/TACACS+, NMS, 시나리오 작성·실행·결과  
> 동반 구현 기획서: `NETVERIFY_STUDIO_PROJECT_SPEC.md`  
> 문서 성격: 구현 가능한 최종 제품 디자인 기준과 검수 기준. 아래 수치는 별도 표시가 없으면 이 제품에 대한 **제안 토큰/수용 기준**이며, 표준의 원문 값이라고 주장하지 않는다.  
> 교차 검수: 동반 구현 기획서의 capability·state·safety 계약을 기준으로 최종 교차 QA를 수행하고 교정 사항을 반영한다.
> 제품 프로파일: 벤더 비종속 표준 프로토콜, Windows 11 대화형 Lab 도구. FIPS/MSI 코드 서명/Windows Service/독립 Watchdog는 V1 UI 범위 밖이다.

**계약 우선순위:** 이 문서는 시각 언어, 정보구조, 상호작용, 접근성, 화면 상태와 PySide6 표현 계약을 소유한다. 이 문서와 `NETVERIFY_STUDIO_PROJECT_SPEC.md`가 충돌하면 **동반 구현 기획서의 capability, state, safety, protocol, security 계약이 우선**한다. UI가 그 계약에 없는 상태·기능·안전 예외를 발명해서는 안 된다.

## 0. 결론

이 제품은 “예쁜 SaaS 대시보드”가 아니라 **장시간 사용하고, 많은 상태를 비교하며, 실패 원인을 추적하는 네트워크 검증 워크벤치**로 설계해야 한다.

핵심 결정은 다음과 같다.

1. 왼쪽에는 6개 안팎의 작업군을 둔 계층형 내비게이션, 위에는 현재 화면의 명령 모음, 가운데에는 표·콘솔·편집기, 오른쪽에는 선택 항목의 상세 검사기를 둔다. Microsoft는 많은 탐색 범주를 일관되게 제공할 때 왼쪽 `NavigationView`를 권장하며, 5~10개의 동등한 최상위 범주에 적합하다고 설명한다. 이 제품은 하위 프로토콜을 작업군으로 묶어 그 범위 안에 맞춘다. [Microsoft NavigationView](https://learn.microsoft.com/en-us/windows/apps/develop/ui/controls/navigationview)
2. “모든 정보를 카드로 포장”하지 않는다. 카드/타일은 독립적으로 행동하거나 선택할 단일 주제에만 사용하고, 반복 데이터는 표, 계층은 트리, 원문은 로그/콘솔, 비교는 분할 화면으로 표현한다. Material은 카드를 “단일 주제의 콘텐츠와 동작”에 쓰도록 정의하고, Carbon은 타일을 같은 평면에 놓으며 그림자를 주지 말라고 명시한다. [Material cards](https://m3.material.io/components/cards/guidelines), [Carbon tile](https://carbondesignsystem.com/components/tile/usage/)
3. 기본 화면은 “넓고 비어 있는 마케팅 화면”이 아니라 **32px 행의 표와 분할 패널을 중심으로 한 중밀도 UI**다. 여백을 없애는 것이 아니라 4px 기반 토큰으로 관계와 그룹을 명확히 한다. Fluent는 4px 기반 spacing ramp를 사용하고, Carbon도 2·4·8 배수 기반 토큰으로 밀도를 통제한다. [Fluent layout](https://fluent2.microsoft.design/layout), [Carbon spacing](https://carbondesignsystem.com/elements/spacing/overview/)
4. 배경 그라디언트, 장식 글로우, 중첩 카드, 과도한 pill, 대형 hero 제목은 사용하지 않는다. 색은 선택·상태·위험·데이터 계열을 설명할 때만 쓴다. Windows는 accent를 중요한 요소와 상호작용 상태에 **절제해서** 사용하라고 한다. [Windows color](https://learn.microsoft.com/en-us/windows/apps/design/signature-experiences/color)
5. 모든 기능을 happy path뿐 아니라 로딩, 빈 데이터, 검색 결과 없음, 부분 성공, 지연, 권한 부족, 연결 끊김, 취소, 재시도 상태까지 설계한다. Carbon은 빈 화면을 첫 사용·검색 결과 없음·시스템/권한/구성 오류로 구분하고 각 상태에 다음 행동을 제공하도록 한다. [Carbon empty states](https://carbondesignsystem.com/patterns/empty-states-pattern/)
6. WCAG 2.2 AA를 웹 전용 체크리스트로 오해하지 않고, 데스크톱 UI에도 적용 가능한 **측정 기준**으로 사용한다. 본문 대비 4.5:1, 필수 제어 경계와 상태 3:1, 가시적 포커스, 최소 24×24px 포인터 타깃, 키보드 순서, 텍스트 오류 식별을 기본 수용 조건으로 삼는다. Qt의 네이티브 접근성 API와 Windows/NVDA 검증을 함께 수행한다. [WCAG 2.2 Quick Reference](https://www.w3.org/WAI/WCAG22/quickref/), [Qt QAccessible](https://doc.qt.io/qtforpython-6/PySide6/QtGui/QAccessible.html)
7. navigation과 action은 capability-driven이다. 제품에 미구현된 기능은 숨기고, 구현되었으나 현재 권한·장비·precondition 때문에 사용할 수 없는 기능만 비활성화하여 이유와 해결 방법을 제공한다.
8. v1 Run에는 `PAUSED`가 없다. `QUEUED / PREFLIGHT / AWAITING_APPROVAL / RUNNING / CANCELLING / PASSED / FAILED / INCONCLUSIVE / ERROR / CANCELLED / ABORTED / ABORTED_ENGINE_CRASH`를 손실 없이 표현한다. 표시 일시정지는 viewer-only이고 수집·실행에 영향을 주지 않는다.
9. 안전은 단일 severity가 아니라 safety class의 집합이다. 승인 화면은 각 class의 precondition, 정확한 대상, 정책, 만료를 독립적으로 보여 준다. listener readiness도 `LOCAL_BOUND`, `FIREWALL_SCOPED`, `REMOTE_PROBE_VERIFIED/UNVERIFIED`를 하나의 초록색 “Ready”로 합치지 않는다.

---

## 1. 조사 결과를 읽는 방법: 사실과 업계 의견의 구분

이 문서는 근거를 다음처럼 구분한다. 같은 문장 안에서도 **출처가 말한 사실**과 **이 제품에 적용한 설계 판단**을 분리해 읽어야 한다.

| 등급 | 포함 자료 | 사용할 수 있는 범위 |
|---|---|---|
| A — 공식 표준·플랫폼 지침 | W3C/WCAG, Microsoft Windows·Fluent, Material, Carbon, GOV.UK, Qt 공식 문서 | 접근성 수용 기준, component 동작, 플랫폼/API 사실의 직접 근거 |
| B — 공급자 공식 관찰·실험 | OpenAI·Anthropic의 공식 프롬프팅 문서, 사용 사례와 내부 실험 | 해당 공급자가 자사 모델·워크플로에서 관찰한 생성 UI 경향과 평가 방법의 근거. 전체 AI 모델의 보편 법칙으로 일반화하지 않음 |
| C — 전문가·커뮤니티 관찰 | 디자인 교육기관 글, 실무자 패턴 모음, Hacker News 토론 | 반복되는 미감을 명명하고 가설을 만드는 보조 근거. 빈도·인과관계·사용성 효과의 정량 증거로 사용하지 않음 |
| 제품 제안 | 이 문서의 토큰, 레이아웃 크기, 성능 목표, 우선순위 | 구현·검증을 시작하기 위한 명시적 가정. 프로토타입과 사용자 시험으로 조정 |

### 1.1 확인 가능한 1차 자료

- OpenAI의 2026년 GPT-5.4 공식 글은 프롬프트가 불충분하면 모델이 학습 데이터의 고빈도 패턴으로 돌아가 **generic structure와 약한 시각 계층**을 만들 수 있다고 설명한다. 같은 글의 app UI 지침은 dense but readable information, minimal chrome, interaction인 경우에만 card 사용, dashboard-card mosaic·일상 제품 UI 뒤의 장식 gradient·경쟁하는 accent 회피를 권한다. 이는 OpenAI가 자사 모델 사용을 위해 제공한 공식 관찰·처방이지, 모든 생성 모델의 보편적 실패율을 측정한 독립 연구는 아니다. [OpenAI, Designing delightful frontends with GPT-5.4](https://developers.openai.com/blog/designing-delightful-frontends-with-gpt-5-4)
- OpenAI 공식 frontend prompt instructions는 SaaS·CRM 같은 운영 도구를 조용하고 실용적이며 업무 중심으로 만들고, oversized hero·장식적 card-heavy layout·마케팅 구성을 피하며, dense but organized information·예측 가능한 탐색·반복 작업을 우선하라고 명시한다. 또한 card 중첩, floating-card형 section, gradient orb/bokeh, 한 색조에 치우친 palette를 금지하고 feature-complete controls/states/views와 viewport별 시각 검증을 요구한다. 이 문서는 **생성 품질을 조정하는 공식 prompt 지침**이지 사용자 연구 결과는 아니다. [OpenAI, Frontend prompt instructions](https://developers.openai.com/api/docs/guides/frontend-prompt)
- OpenAI의 Codex frontend 사용 사례는 visual reference, 기존 component/token 재사용, empty/loading을 포함한 여러 상태의 참조, 실제 렌더링의 반복 비교를 권한다. GPT-5 Codex prompting guide도 frontend가 “AI slop” 또는 안전하고 평균적인 레이아웃으로 수렴하지 않게 하고 purple-on-white default를 피하라고 직접 지시한다. 두 자료는 디자인 시스템과 시각 검증이 생성 결과의 편차를 줄이는 **OpenAI 제품 지침**으로 사용한다. [OpenAI, Build responsive front-end designs](https://developers.openai.com/codex/use-cases/frontend-designs), [OpenAI, Codex Prompting Guide](https://developers.openai.com/cookbook/examples/gpt-5/codex_prompting_guide)
- Anthropic의 2026년 공식 프롬프팅 문서는 지시가 없을 때 모델이 일반적인 패턴으로 수렴해 이른바 “AI slop” 미감을 만들 수 있다고 명시하고, 흔한 예로 Inter/Arial, 흰 배경 위 보라색 그라디언트, 예측 가능한 레이아웃, 맥락 없는 cookie-cutter 디자인을 든다. 이는 **한 AI 제공자의 제품 관찰과 지침**이지 모든 생성 모델을 대상으로 한 독립 학술 실험은 아니다. [Anthropic prompting best practices – Frontend design](https://platform.claude.com/docs/en/build-with-claude/prompt-engineering/claude-prompting-best-practices#frontend-design)
- Anthropic의 2026년 엔지니어링 글은 별도 평가 에이전트로 디자인을 반복 검토한 실험에서 무개입 출력이 “안전하고 예측 가능한 레이아웃”으로 기울었고, 평가 기준에 일관성·독창성·타이포 계층·spacing·대비·실제 사용성을 넣었다고 보고한다. “흰 카드 위 보라색 그라디언트”를 AI 생성의 전형적 흔적으로 직접 언급한다. 이것 역시 **Anthropic 내부 실험 보고**다. [Anthropic, Harness design for long-running application development](https://www.anthropic.com/engineering/harness-design-long-running-apps)
- Fluent 2, Windows, Material 3, Carbon, WCAG/W3C, GOV.UK와 Qt 문서는 카드 용도, 간격, 색, 표, 상태, 오류, 접근성, 구현 API에 대한 검증 가능한 규칙 또는 플랫폼 권고를 제공한다.
- Nielsen Norman Group의 휴리스틱은 시스템 상태 가시성, 일관성, 오류 예방, 회상보다 인지, 유연성과 효율성, 최소주의, 오류 복구를 요구한다. “최소주의”는 정보를 무작정 줄이는 스타일이 아니라 관련 없는 신호를 제거해 필요한 신호를 강화하는 원칙이다. [NN/g 10 Usability Heuristics](https://www.nngroup.com/articles/ten-usability-heuristics/), [NN/g Aesthetic and Minimalist Design](https://www.nngroup.com/articles/aesthetic-minimalist-design/)

### 1.2 보조로 사용한 업계 관찰

다음은 2025~2026년 생성 UI를 다룬 디자이너·개발자 커뮤니티의 반복 관찰이다. **빈도에 대한 정량 연구가 아니라 전문가 의견/현장 관찰**로 취급한다.

| 관찰 | 근거 성격 | 이 문서에서의 처리 |
|---|---|---|
| 보라·파랑 그라디언트, 네온, 글로우가 맥락과 무관하게 반복됨 | 디자인 교육기관의 2026년 업계 글 및 커뮤니티 관찰 | “AI가 반드시 이렇게 만든다”가 아니라, 통신장비 검증 업무에 의미 없는 장식이므로 금지 |
| 모든 블록이 카드가 되고 카드가 중첩됨 | 업계 글에서 “cards for every block”로 지적 | 공식 Material/Carbon의 카드·타일 용도와 대조하여 사용 조건을 제한 |
| 색·아이콘·강조가 너무 많아 모두 같은 우선순위로 보임 | 전문가 의견 | Fluent의 절제된 accent와 WCAG의 상태 전달 원칙으로 교정 |
| 큰 hero, 넓은 빈 공간, 얕은 정보 밀도 | 생성형 랜딩 페이지에 대한 반복 관찰 | 전문 도구에서는 page title 20px, command bar 40~44px, 본문 12~16px padding으로 제한 |
| 샘플 데이터는 화려하지만 오류·빈 화면·긴 값·키보드 상태가 없음 | 프로토타입/“vibe coding” 비판 | 상태 매트릭스와 엣지케이스 테스트를 납품 조건으로 만듦 |

보조 출처: [The Fountain Institute, 7 Signs a UI Has Been Vibe Coded](https://www.thefountaininstitute.com/blog/signs-vibe-coded-ui), [Impeccable, Slop](https://impeccable.style/slop), [Hacker News 토론: Every vibe-coded website is the same page](https://news.ycombinator.com/item?id=45622944). 이 출처들의 학습 데이터 원인 설명은 검증된 인과관계로 인용하지 않고, 패턴을 명명하는 참고로만 사용한다.

### 1.3 이 제품에 적용할 판단 기준

생성 UI처럼 “보이는가”보다 아래 질문이 더 중요하다.

- 이 시각 요소가 **업무 의미**를 전달하는가?
- 사용자가 현재 장비·세션·시간 범위·데이터 출처를 즉시 알 수 있는가?
- 같은 종류의 데이터가 같은 구성요소와 같은 단위로 표현되는가?
- 정상뿐 아니라 실패·부분 성공·지연·취소 상태가 행동 가능한가?
- 마우스 없이 작업 가능하고, 포커스·선택·연결·실행 상태를 색 없이도 구별할 수 있는가?
- 125%/150% Windows 배율, 긴 IPv6/OID/XML, 10만 건 로그에서도 구조가 유지되는가?

---

## 2. 제품 성격과 사용자 작업

### 2.1 주 사용자

| 사용자 | 대표 목표 | UI가 지원해야 할 것 |
|---|---|---|
| 검증 엔지니어 | 장비 기능·프로토콜·회귀 시나리오 검증 | 빠른 반복, 템플릿, 변수, assertion, 판정·증적 drill-down |
| NOC/운영 엔지니어 | 장애 징후와 현재 상태 확인 | live tail, 필터, 상관 시간축, 장비 문맥, 경고에서 원문으로 drill-down |
| 개발/프로토콜 엔지니어 | 패킷·응답·RPC·속성 수준 원인 분석 | 원문 보존, 구조화 보기와 raw 보기 병행, 안전한 복사와 provenance |
| 자동화/릴리스 담당 | 여러 장비와 빌드의 검증 실행 | 실행 큐, 병렬성, 재실행, run-scoped evidence bundle과 provenance |

### 2.2 핵심 객체 모델

UI는 화면 이름보다 객체 관계를 일관되게 반영해야 한다.

- **Device**: 주소, 역할, 플랫폼, 연결 프로필, 자격 증명 참조, 태그
- **Session**: Device + Protocol + 시작/종료 + 연결 상태 + transcript
- **Observation**: Syslog/SNMP/Flow/NMS 이벤트 + 수집 시각 + 장비 시각 + 원문
- **Operation**: GET/WALK/SET, RPC, transfer, AAA request, NTP query 등 단일 실행
- **Scenario**: 단계, 변수, 조건, assertion, 정리 단계
- **Run**: Scenario의 특정 버전 + 대상 + 환경 + 시작/종료 + 상태
- **Step result**: 입력, 출력, 판정, 소요 시간, 재시도, 증적
- **Artifact**: redacted 로그, XML/JSON, protocol 파일·raw byte, checksum과 provenance

따라서 모든 상세 화면의 상단에는 최소한 `장비 / 프로토콜 또는 시나리오 / 실행·세션 상태 / 기준 시간대`가 표시되어야 한다. “성공 92%”처럼 출처와 분모가 없는 숫자는 금지한다.

---

## 3. 전체 디자인 원칙

### 3.1 작업이 먼저이고 chrome은 조용해야 한다

콘솔, 표, XML, 로그, 그래프가 화면의 80% 이상을 차지한다. 페이지 상단에 마케팅식 소개문, 큰 아이콘, 큰 빈 공간을 두지 않는다. Windows의 타이포 지침은 정보 전달, 구조, 가독성을 타이포의 주된 역할로 규정하며, 보통 본문 14/20, subtitle 20/28의 type ramp를 제공한다. [Windows typography](https://learn.microsoft.com/en-us/windows/apps/design/signature-experiences/typography)

### 3.2 “프로토콜 목록”과 “사용자 작업”을 함께 반영한다

왼쪽 내비게이션은 관찰, 서비스 검증, 자동화처럼 작업군으로 묶되, 하위 항목에는 익숙한 프로토콜 이름을 그대로 쓴다. 사용자가 “SNMP가 어디 있지?”를 추론하게 만들지 않는다. NN/g의 “회상보다 인지” 원칙에 따라 현재 project의 장비·시나리오와 현재 화면 filter를 눈에 보이는 선택지로 제공한다. [NN/g heuristics](https://www.nngroup.com/articles/ten-usability-heuristics/)

### 3.3 개요는 개요일 뿐, 모든 화면을 대시보드로 만들지 않는다

대시보드는 “한눈에 보고 빠르게 행동할 정보”의 단일 화면이다. [NN/g dashboard definition](https://www.nngroup.com/articles/dashboards-preattentive/) 개요 화면에는 예외, 실패, 현재 실행, 수집 중단처럼 행동 가능한 요약만 둔다. SNMP WALK 결과나 Flow record, 시나리오 step은 카드 그리드가 아니라 표/트리로 표시한다.

### 3.4 밀도와 계층을 동시에 설계한다

전문 도구의 밀도는 행을 무작정 좁게 만드는 것이 아니다.

- 반복 데이터는 열 정렬, 고정 헤더, 같은 단위, 같은 숫자 자릿수로 압축한다.
- 그룹 사이는 16~24px, 그룹 내부는 4~8px로 차이를 둔다.
- 본문을 둘러싼 장식 박스는 줄이고, 구분선·배경층·타이포·proximity를 사용한다.
- 사용자가 `Compact 28px / Standard 32px / Comfortable 40px` 행 밀도를 선택하게 하되 기본은 32px로 한다.

Fluent는 spacing을 중요도와 다음 시선 방향을 안내하는 수단으로 설명하고, 일관된 리듬을 강조한다. [Fluent layout](https://fluent2.microsoft.design/layout)

### 3.5 한 화면에는 한 시각 문법을 사용한다

- accent는 선택, 포커스, 주 동작에 한정한다.
- 위험, 경고, 성공, 정보 색은 semantic role로만 사용한다.
- radius, border, row height, icon size를 토큰 외 값으로 만들지 않는다.
- 같은 “실행”은 어디서나 같은 아이콘·동사·진행 상태를 사용한다.
- emoji는 내비게이션이나 상태 아이콘으로 사용하지 않는다.

Fluent는 design token을 색·타이포·spacing·elevation을 하드코딩하지 않고 일관되게 적용하는 저장 값으로 정의한다. [Fluent design tokens](https://fluent2.microsoft.design/design-tokens)

### 3.6 상태는 항상 보이고, 사용자가 복구할 수 있어야 한다

연결 중, 인증 중, 응답 대기, 재연결, 표시 일시정지, 취소 요청 중을 모두 “로딩” 하나로 합치지 않는다. 시스템 상태를 적절한 시간 안에 알려야 한다는 NN/g 1번 휴리스틱과, 포커스를 이동하지 않은 상태 변경도 보조 기술에 전달해야 한다는 WCAG 4.1.3을 적용한다. [NN/g system status](https://www.nngroup.com/videos/usability-heuristic-system-status/), [W3C status messages](https://www.w3.org/WAI/WCAG22/Understanding/status-messages.html)

### 3.7 파괴적·보안 민감 작업은 빠르되 실수하기 어렵게 한다

- SNMP SET, NETCONF edit-config/commit과 파일 overwrite는 읽기 작업과 시각적으로 분리한다.
- 실행 전 `대상 / 변경 값 / 영향 범위 / rollback 가능 여부`를 보여 준다.
- 안전 요구는 하나의 “위험도”로 축약하지 않는다. scenario와 action에서 파생된 safety class의 합집합을 구하고 각 class의 precondition과 승인을 모두 통과시킨다.
- 승인 화면은 class별 정확한 대상, 적용 정책, rollback/cleanup, 승인자, 만료 시각을 표시한다. 승인 후 scenario·parameter·inventory·policy·fixture hash 중 하나라도 바뀌면 전체 승인을 무효화하고 다시 preflight한다.
- 반복 실행에서는 “항상 확인”을 무조건 강제하기보다 승인된 exact fixture, 구현 기획서의 preflight, before/after 검증과 권한 정책을 제공한다.
- 자격 증명은 값이 아닌 참조 이름만 표시하고, 로그·clipboard·run-scoped evidence bundle에서 기본 마스킹한다.

### 3.8 결과는 판정과 증적을 분리하되 연결한다

“실패” 행에는 실패 assertion과 핵심 값이 먼저 보이고, 원문 로그/XML/패킷 증적은 같은 행의 상세 패널에서 연다. 판정 로직 버전, 시나리오 버전, 장비, 시간대, 수집 누락 여부를 결과와 함께 보존한다.

### 3.9 키보드는 부가 기능이 아니라 주 입력이다

장시간 콘솔과 표를 오가는 사용자는 키보드가 빠르다. 모든 명령에 메뉴 경로와 shortcut을 제공하고, toolbar icon에는 label/tooltip/accessible name을 둔다. Fluent toolbar 지침도 아이콘만 쓸 때 익숙한 아이콘과 시각 사용자용 tooltip, screen reader용 이름을 요구한다. [Fluent Toolbar](https://fluent2.microsoft.design/components/web/react/core/toolbar/usage)

### 3.10 성능 상태를 숨기지 않는다

수집이 화면 표시보다 빠르면 UI는 무한 append로 얼지 말고 batch, ring buffer, backpressure를 사용한다. “실시간”이라는 말 대신 마지막 수신 시각, 표시된 건수/전체 건수, 드롭·샘플링 여부, 화면 갱신 일시정지 여부를 표시한다.

### 3.11 구현된 capability만 약속한다

UI에는 현재 build의 backend가 구현하고 acceptance를 통과한 capability의 명령과 상태만 노출한다. 제품 자체에 미구현된 기능은 navigation, menu, tab, toolbar에서 숨기며 빈 placeholder나 출시 예고 항목으로 광고하지 않는다.

구현된 capability가 선택한 장비·profile에서 `UNSUPPORTED`이거나 현재 권한·연결·precondition 때문에 사용할 수 없을 때는 문맥을 보존한다. 이미 열린 artifact/deep link에는 `지원되지 않음`, `권한 부족`, `선행 조건 미충족` 상태와 근거·해결 방법을 표시하고, 해당 action은 비활성화한다. 이 경우에만 disabled가 허용된다. backend가 새 capability를 보고하면 navigation, command, state vocabulary와 acceptance fixture를 함께 활성화한다.

### 3.12 listener readiness는 세 축으로 분리한다

listener가 local socket을 열었다는 사실, Windows Firewall scope가 준비되었다는 사실, DUT에서 실제로 도달했다는 사실은 서로 다르다.

| 축 | 상태 | UI 표시 |
|---|---|---|
| Local endpoint | `LOCAL_BOUND` / `LOCAL_BIND_FAILED` | 선택한 local lab IP·port, address family, owning process 또는 충돌 이유 |
| Firewall | `FIREWALL_SCOPED` / `FIREWALL_BLOCKED` / `FIREWALL_UNVERIFIED` | 적용 profile, local/remote scope, rule lease와 변경 주체 |
| Remote path | `REMOTE_PROBE_VERIFIED` / `REMOTE_PROBE_UNVERIFIED` / `REMOTE_PROBE_FAILED` | probe 출발점, 대상 DUT, 시각, 실패 단계 또는 미검증 이유 |

세 축을 하나의 `Ready` lamp로 합치지 않는다. 기본은 loopback 또는 사용자가 고른 **하나의 lab NIC 주소**이며, wildcard bind를 추천값·예제·자동 fallback으로 제공하지 않는다. 외부 listener가 필요하면 정확한 local address, remote allowlist, port, rate, lease, firewall scope를 먼저 확인한다.

### 3.13 safety class는 집합으로 승인한다

동반 구현 기획서 v0.5의 정확한 safety class 집합은 `READ_ONLY`, `TEST_TRAFFIC`, `EXTERNAL_LISTENER`, `LEGACY_PROTOCOL`, `CONFIGURATION_CHANGE`, `FILE_MUTATION`, `AAA_DECISION`, `HOST_ADMIN`이다. UI는 이 여덟 class가 서로 독립적으로 동시에 존재할 수 있는 구조여야 한다. `SECRET_BEARING`은 safety class가 아니라 artifact 분류이므로 증적 조회·내보내기 권한 UI에서 별도로 표현한다.

- 한 class를 가장 높은 severity로 선택해 나머지를 숨기지 않는다.
- engine이 도출한 class와 scenario가 선언한 class를 비교하고, 누락이 있으면 schema/preflight 오류로 시작을 차단한다.
- 승인 표의 각 행은 `class / 이유 / 대상 / precondition / rollback·cleanup / 승인자 / 만료 / 상태`를 제공한다.
- class 하나라도 미승인·만료·대상 불일치이면 실행 버튼은 비활성화되고 오류 요약에서 해당 행으로 이동한다.
- class별 승인은 색뿐 아니라 icon, text, 만료 시각과 대상 diff로 구분한다.

---

## 4. AI/GPT 생성 UI anti-pattern → 개선 매핑

| Anti-pattern | 왜 이 도구에서 문제인가 | 개선 규칙 | 검수 방법 |
|---|---|---|---|
| 보라·파랑 그라디언트 기본값 | 브랜드·상태·프로토콜 의미가 없고 데이터 색과 경쟁 | canvas/surface는 단색 neutral. gradient는 Flow heatmap 같은 연속량 표현에만 허용 | 배경·버튼·제목 CSS/QSS에 장식 gradient 0개 |
| 어두운 화면의 장식 glow/blur orb | 콘솔/경고/포커스와 혼동, 대비와 피로 악화 | 깊이는 surface tone, 1px stroke, 제한된 elevation으로 표현 | glow가 상태 또는 상호작용을 설명하지 못하면 제거 |
| 모든 요소의 큰 radius/pill | 필터, 상태, 버튼, 컨테이너의 구별이 사라짐 | nav/tab/table은 0, badge 2, input/button 4, popover/dialog 8~12 | 토큰 외 radius 0개. Fluent radius 기준 참고: [Fluent shapes](https://fluent2.microsoft.design/shapes) |
| card-in-card-in-card | 정보 계층보다 테두리 계층이 더 강해지고 가용 면적 감소 | 같은 평면은 section + heading + divider. 독립 선택/행동 단위만 card/tile | 중첩 카드 금지; 예외는 명시된 독립 widget 1단계 |
| 모든 기능을 dashboard card로 표현 | 표 정렬·비교·대량 선택·키보드 이동이 사라짐 | 반복 데이터는 DataGrid/Table, 계층은 Tree, 원문은 viewer/editor | 같은 필드 구조 3건 이상을 카드로 반복하면 재검토 |
| 48~72px hero 제목과 설명문 | 전문 도구의 첫 화면 정보를 아래로 밀어냄 | page title 20px/28 line, 필요 시 1줄 설명 13~14px. header 영역 48~56px | 1366×768에서 본 데이터가 접히지 않음 |
| 목적 없는 큰 여백 | 스캔 거리가 커지고 장비 간 비교량 감소 | 외곽 12~16px, section 16~24px, control 내부 4~12px | spacing token overlay로 임의값 검사 |
| 반대로 모든 것을 2px 간격으로 압축 | 그룹과 우선순위가 사라짐 | 내부/그룹/section 간격의 최소 2단계 차이를 유지 | 5초 blur test에서도 큰 영역이 구분되는지 확인 |
| 타이포 계층 없음 | label, 값, 경고, raw data가 같은 무게 | 12 caption, 13 data, 14 body, 16 section, 20 page의 제한된 ramp | 한 화면 type size 5개 이하, weight 400/600 중심 |
| 랜덤 spacing과 크기 | AI 출력의 국소 최적화가 전체 리듬을 깨뜨림 | 4px 기반 token만 사용, 2/6/10은 icon optical 보정에 한정 | QSS 및 layout margin 정적 검사 |
| Lucide류 큰 아이콘과 emoji 장식 | 의미보다 “현대적 모양”을 앞세우고 Windows 문법과 불일치 | Segoe Fluent/일관된 SVG set의 16/20px 아이콘. 장식 아이콘 제거 | 아이콘마다 기능 이름·tooltip·accessibleName 존재 |
| 아이콘만 있는 toolbar | 신규·저빈도 명령을 추측하게 함 | 핵심 2~4개는 icon+text, 나머지는 tooltip/overflow; 파괴적 동작 분리 | 마우스/keyboard/reader로 이름 확인 |
| 모든 행동이 primary button | 우선순위가 사라짐 | pane당 primary 1개, secondary text/outline, tertiary menu | 파란 filled button 수를 scope별 검수 |
| 색만으로 pass/fail/severity 표현 | 색각·고대비·흑백에서 의미 소실 | 아이콘 + 단어 + 색 + 필요 시 shape/pattern | grayscale과 Windows high contrast에서 판정 가능 |
| disabled control만 보여 주고 이유 없음 | 사용자가 권한/선행 조건/연결 상태를 추측 | disabled 옆 tooltip 또는 inline reason, 가능하면 해결 행동 제공 | Tab/hover/reader로 이유 확인 |
| placeholder를 label로 사용 | 입력 뒤 형식·의미를 잊고 오류 위치가 불명확 | 영구 label + example/helper + inline validation | 모든 input에 visible label 존재 |
| 무한 spinner | 단계·소요·취소 가능 여부가 없음 | 짧고 불확정이면 spinner+동사, 다단계면 progress+현재 단계, 표 자리면 skeleton | 2초 이상 작업은 상태 텍스트·취소 정책 표시 |
| 성공 toast만 잠깐 표시 | 놓치기 쉽고 감사 추적이 안 됨 | 상태바 + activity log + 필요한 경우 toast. 오류는 관련 위치에 지속 | toast 사라져도 결과를 다시 찾을 수 있음 |
| 오류 코드만 노출 | 문제와 해결 행동을 모름 | “무엇을 못했는지 / 왜 / 다음 행동 / 상세 코드” 순서 | NN/g의 평문·정확한 문제·해결책 기준 적용: [NN/g heuristics](https://www.nngroup.com/articles/ten-usability-heuristics/) |
| 빈 white canvas | 기능 고장인지 아직 데이터가 없는지 불명확 | first use/no result/no data/error/permission/configuration을 구분 | 상태별 fixture/screenshot 보유 |
| 표를 정적 스크린샷처럼 생성 | 정렬, filter, column, selection, keyboard가 누락 | 표 공통 shell과 model/view 패턴 사용; 내보내기는 별 capability가 있을 때만 | Carbon table 기능 기준과 대조: [Carbon data table](https://carbondesignsystem.com/components/data-table/usage/) |
| 차트가 장식 KPI sparkline | 정확한 값·단위·기간·데이터 누락을 숨김 | 사용 질문에 맞는 chart만 사용하고 표·축·단위·gap을 제공 | 제목을 질문으로 바꿔도 답이 되는지 검수 |
| “해커” 분위기의 monospace 남용 | 일반 label/설명의 가독성과 계층을 저해 | monospace는 console, raw log, OID, XML/JSON, fixed-width ID에만 | 일반 내비게이션/폼은 Segoe/Malgun |
| 긴 작업 후 AI가 스스로 “완성” 판정 | 기능은 보여도 실제 상호작용·상태 누락 가능 | 생성자와 별도 reviewer, 상태 fixture, keyboard/contrast/performance test | Anthropic의 독립 evaluator 교훈 참고: [Harness design](https://www.anthropic.com/engineering/harness-design-long-running-apps) |
| 아직 없는 기능을 disabled menu/빈 tab으로 노출 | 제품 범위를 과장하고 사용자가 권한 문제와 미구현을 구분하지 못함 | backend capability가 구현된 명령만 노출; 현재 문맥 때문에 일시 불가한 경우에만 disabled + 이유 | v1 capability manifest와 화면별 command inventory 대조 |
| 여러 safety class를 빨간 “고위험” 하나로 축약 | listener CIDR, config rollback, 파일 대상, AAA policy 같은 독립 통제가 사라짐 | class 집합을 행별로 표시하고 각 precondition·대상·승인·만료를 검증 | class 하나를 제거하면 preflight가 wire action 전에 실패하는 fixture |
| bind 성공만으로 초록색 “Ready” 표시 | firewall/GPO 또는 DUT 경로 실패를 숨김 | local bind, firewall scope, remote probe를 독립 상태·시각으로 표시 | 세 축의 성공/실패/미검증 조합 fixture를 각각 확인 |

### 4.1 OpenAI 공식 생성 지침을 PySide6 도구로 번역

아래 표의 왼쪽은 OpenAI 공식 문서의 지침이고, 오른쪽은 이를 웹 UI 그대로 복사하지 않고 이 Qt Widgets 제품에 적용한 **설계 추론**이다. OpenAI 문서도 도메인과 기존 디자인 시스템을 우선하라고 하므로, 마케팅 페이지용 이미지·모션 권고는 이 운영 도구에 가져오지 않는다.

| OpenAI 공식 지침 | 이 PySide6 제품의 적용 |
|---|---|
| 불충분한 지시에서는 high-frequency pattern, generic structure, weak hierarchy로 돌아갈 수 있음 | 생성 단계 전에 객체 모델·IA·대표 task·화면 해부·상태 매트릭스를 입력 계약으로 고정하고, “현대적인 dashboard” 같은 추상 지시만 사용하지 않음 |
| app UI는 quiet, dense but readable, minimal chrome이며 card는 interaction일 때만 사용 | `QTableView`, tree, console, editor, splitter가 기본 작업면. `QFrame/QGroupBox`는 의미 있는 interaction boundary가 아니면 제거하고 heading·spacing·divider로 구획 |
| nested card, floating-card section, dashboard-card mosaic, gradient orb, purple bias를 피함 | QSS에서 장식 gradient/glow와 임의 purple을 금지. gradient는 Flow heatmap 등 데이터 연속량 encoding에만 허용하고, surface는 neutral semantic token 사용 |
| existing component/design system과 token을 재사용 | `foundations/`의 semantic token과 공통 component를 single source of truth로 사용하고 feature별 QSS·유사 component 재발명을 막음 |
| visual reference와 여러 상태를 제공하고 실제 렌더링을 비교·반복 | SSH·Syslog·NETCONF·Scenario/Run 4개 대표 화면의 light/dark, 1366×768, 125/150/200%, loading/empty/error/long-data 기준 스크린샷을 만들고 Qt screenshot harness + `QTest`/`pytest-qt`로 외형과 동작을 회귀 검증 |
| feature-complete controls, states, views를 만들고 viewport에서 겹침·잘림·행동을 확인 | happy path 데모가 아니라 hover/focus/selected/disabled, first use/no result/error/partial/offline/cancel fixture를 납품 조건으로 삼고, NVDA·keyboard·multi-DPI는 별도 수동 검증 |

근거: [OpenAI GPT-5.4 frontend guide](https://developers.openai.com/blog/designing-delightful-frontends-with-gpt-5-4), [OpenAI frontend prompt instructions](https://developers.openai.com/api/docs/guides/frontend-prompt), [OpenAI Codex frontend use case](https://developers.openai.com/codex/use-cases/frontend-designs).

---

## 5. 정보구조(IA)

### 5.1 왼쪽 내비게이션

최상위 6개 작업군과 하위 프로토콜로 구성한다.

| 최상위 | 하위 화면 | 목적 |
|---|---|---|
| 개요 | 운영 개요 | 실패·중단·현재 실행·최근 대상 중심의 exception-first 홈 |
| 장비·세션 | 장비, 연결 프로필, 활성 세션 | 대상과 연결 문맥 관리 |
| 관찰 | 콘솔, Syslog, SNMP, Flow, NMS | 실시간/수집 데이터 탐색 |
| 서비스 검증 | NETCONF, 파일 전송, NTP, AAA | 요청 작성·실행·응답 검증 |
| 자동화 | 시나리오, 실행 모니터 | 작성, 큐, 병렬 실행, 실행 취소 |
| 결과 | 실행 결과, 아티팩트 | 판정, drill-down, run-scoped evidence bundle |

설정은 왼쪽 pane 하단에 고정한다. Windows app settings 지침도 `NavigationView`에서 설정 항목을 하단에 고정하도록 한다. [Windows app settings](https://learn.microsoft.com/en-us/windows/apps/design/app-settings/guidelines-for-app-settings)

내비게이션은 제품 로드맵이 아니라 현재 capability의 지도다. v1에서 backend가 구현하지 않은 화면은 disabled 항목이나 빈 placeholder로 남기지 않고 노출하지 않는다.

v1 NMS의 local navigation은 `인벤토리(Inventory) / 상태(Status) / 알람(Alarm) / 타임라인(Timeline)` 네 화면뿐이다. Topology는 `CAP.NMS.TOPOLOGY`의 target인 `POST-V1`에 구현되고 독립 acceptance를 통과한 뒤에만 추가한다. Alarm assignment는 현재 capability 자체가 없으므로 향후 구현 기획서에 capability·permission·audit·acceptance가 정의되기 전까지 추가하지 않는다. 그 전에는 비활성 tab, menu, badge, 안내용 빈 화면도 만들지 않는다.

### 5.2 앱 shell

| 영역 | 제안 크기 | 내용 |
|---|---:|---|
| 네이티브 title bar | OS 기본 | 앱명, 문서/세션 dirty 표시, 표준 최소화·최대화·닫기 |
| 왼쪽 navigation | 232px expanded / 48px compact | 작업군, badge는 “미처리 오류/활성 실행”처럼 행동 가능한 수만 |
| page context row | 48~56px | 20px 제목, breadcrumb, 장비/세션 scope, 연결 상태 |
| command bar | 40~44px | 현재 화면의 빈번한 명령, 검색·필터, overflow |
| workspace tabs | 32px, 필요할 때만 | 여러 콘솔·결과·편집 문서. 탭 1개면 자동 숨김 가능 |
| center workspace | flexible | 표, 콘솔, editor, chart |
| inspector | 280~420px, 접기/resize | 선택 행/step/요청의 상세, raw, 메타데이터 |
| status bar | 24px | backend 연결, 수집 상태, 표시/전체 건수, 시간대, background jobs; listener 화면에서는 local bind/firewall/remote probe의 독립 요약 |

Windows CommandBar는 가장 자주 쓰는 작업을 노출하고 중요도 순으로 primary command를 배치하며, 폭이 부족하면 overflow로 이동시키는 패턴을 제공한다. [Windows Command bar](https://learn.microsoft.com/en-us/windows/apps/develop/ui/controls/command-bar) 본 제품에서도 command bar는 줄바꿈하지 않고, 저빈도 명령은 `…`에 넣는다.

### 5.3 범위(scope) 규칙

- **전역 장비 선택기**를 남용하지 않는다. 장비를 바꾸면 파괴적인 현재 작업이 바뀌는 화면에서는 해당 작업 안에 명시적인 대상 선택기를 둔다.
- 상단 scope chip은 `장비명 · mgmt IP`, `세션 프로토콜`, `Local/UTC`처럼 값을 축약 표시하되, chip 자체가 필터이면 selected 상태와 제거 동작을 제공한다.
- 시간 범위는 Flow/NMS/실행 결과처럼 필요할 때만 화면 수준에 둔다. Syslog live tail의 시간은 “Live”와 고정 구간을 명확히 구분한다.
- 사용자가 화면을 떠나도 실행/수집은 계속되며, 왼쪽 badge와 status bar에서 접근할 수 있다.

### 5.4 탐색과 작업 탭

- 왼쪽 내비게이션은 **기능 위치**, workspace tab은 **열려 있는 작업 인스턴스**다. 둘을 같은 것으로 보이게 하지 않는다.
- 탭 이름은 `sw-core-01 · SSH`, `Run #1842`, `NETCONF RPC #41`처럼 객체를 포함한다.
- 연결 중인 콘솔/dirty scenario 탭을 닫을 때만 확인하고, 저장된 결과 탭은 즉시 닫는다.
- 현재 열린 탭 검색과 동일 장비의 capability-backed 관련 화면 열기를 제공한다. 닫힌 탭의 별도 영구 history는 만들지 않는다.
- 뒤로 가기는 inspector의 선택 변경이 아니라 페이지/객체 이동 이력에 적용한다.

### 5.5 권장 shortcut

| 기능 | Shortcut |
|---|---|
| 명령 검색/화면 이동 | `Ctrl+K` |
| 장비 검색 | `Ctrl+Shift+D` |
| 새 콘솔 | `Ctrl+Shift+T` |
| 실행 | `F5` |
| 실행 취소(Cancel) | `Shift+F2` 또는 명시적 메뉴 |
| 현재 화면 검색 | `Ctrl+F` |
| filter panel | `Ctrl+Shift+F` |
| inspector 열기/닫기 | `Ctrl+I` |
| 다음/이전 workspace tab | `Ctrl+Tab` / `Ctrl+Shift+Tab` |
| 로그 표시 일시정지/따라가기 | `Space`(표에 포커스가 없을 때) 또는 `Ctrl+Space` |
| 선택 행 상세 | `Enter` |
| 화면 새로고침 | `F5`와 충돌하므로 `Ctrl+R`; 시나리오 실행은 `F5` |

Shortcut은 menu/tooltip에도 표시한다. V1은 위 고정 mapping을 사용하며 별도 shortcut 저장·재지정 기능은 제공하지 않는다. Console 안에서는 원격 shell shortcut과 앱 shortcut 충돌을 피하기 위해 앱 명령에 `Ctrl+Shift` 조합을 우선한다.

---

## 6. 화면별 와이어프레임 설명

아래 설명에서 “오른쪽 inspector”는 동일한 3개 탭 문법을 가능한 한 재사용한다: `요약 / 원문 / 메타데이터`. listener를 여는 화면은 공통 preflight strip에서 `LOCAL_BOUND / FIREWALL_SCOPED / REMOTE_PROBE_*`를 독립적으로 표시하고, 세 상태가 모두 확인되지 않았는데 전체를 “준비됨”으로 표시하지 않는다.

### 6.1 운영 개요

**목표:** 꾸미기용 KPI가 아니라 지금 처리할 예외와 이어서 할 일을 보여 준다.

- 상단: 4개의 **flat metric strip** — `활성 세션`, `실행 중`, `최근 24h 실패`, `수집 지연`. 각 항목은 카드 그림자 없이 같은 행에 구분선으로 나누며 클릭 시 필터된 목록으로 이동한다.
- 왼쪽 2/3: `주의 필요` 표. 심각도, 객체, 문제, 시작 시각, 지속 시간, 다음 행동. `INCONCLUSIVE`와 `ABORTED_ENGINE_CRASH`는 실패 수치 안에 숨기지 않고 별도 이유로 노출한다.
- 오른쪽 1/3: `실행 중`과 `최근 대상`. 진행 중 run은 단계·진행률·`실행 취소(Cancel)` 버튼을 제공한다.
- 하단: 최근 실패 run 표. “성공률 도넛”보다 실패 추세가 필요할 때만 작은 line chart를 둔다.
- 완전 정상일 때: “현재 주의가 필요한 항목 없음”과 마지막 갱신 시각만 표시한다. 축하 일러스트와 대형 hero는 쓰지 않는다.

### 6.2 장비·연결 프로필

- 상단 command bar: `장비 추가`, `가져오기`, capability-backed `연결 preflight`, 검색, tag/filter, column 설정.
- 중앙: `QTableView` 기반 장비 표 — 이름, mgmt IP, 역할, 플랫폼, 마지막 접속, 도달 가능성, 활성 세션, tag.
- 왼쪽 선택적 tree: 사이트/랩/역할 그룹. table과 동기화하되 tree 자체를 또 카드로 감싸지 않는다.
- 오른쪽 inspector:
  - 요약: 주소·역할·프로필 참조
  - 연결: SSH/Telnet/SNMP/NETCONF/AAA별 포트와 자격 증명 **참조명**
  - 활동: 최근 세션·run·오류
- `연결 preflight`는 선택 endpoint의 implemented protocol capability action에만 dispatch한다. 해당 action이 정의한 DNS/transport/handshake/auth/capability 단계를 독립 상태로 보이고 generic cross-protocol test를 발명하지 않는다.
- 자격 증명 값은 read-back하지 않는다. 새 값 입력 또는 vault 참조 교체만 허용한다.

### 6.3 SSH/Telnet 콘솔

- workspace tab 한 개가 하나의 session이다. 탭 label에 장비, protocol, 연결 점을 표시한다.
- 상단 session bar: `연결/재연결`, `연결 끊기`, encoding, terminal size, 검색, clear(보기만), `…`. Transcript는 FR-CLI-005에 따라 항상 보존되며 `Recording`은 끌 수 없는 read-only 상태다.
- 가운데: terminal viewport가 전체 공간을 차지한다.
- 오른쪽 접이식 inspector:
  - 세션: host, port, 시작, cipher/host key(SSH), terminal size
  - 명령 기록: timestamp, command, exit/marker
  - 현재 viewer session에만 존재하는 비영구 transcript marker
- 하단 status: `Connected · 12m 04s · UTF-8 · 132×38 · Recording`. 색만 쓰지 않는다.
- Telnet은 평문 위험을 연결 dialog에 명시하고, 프로필에 승인된 경우에만 허용하는 정책을 지원한다.
- manual scroll 시 auto-follow를 자동 중지하고 `↓ 새 출력 284줄 · 따라가기`를 표시한다.
- raw ANSI 색은 theme에 맞춰 contrast-safe palette로 매핑하며, 배경 glow·scanline 같은 장식은 금지한다.

### 6.4 Syslog

- command bar: live/fixed time toggle, **표시 일시정지**, severity, facility, host, current filter, search/regex.
- 중앙 표: `수신 시각`, `장비 시각`, `Δ`, `Severity`, `Host`, `Facility`, `App/PID`, `Message`.
- severity는 3px indicator + icon + 축약어로 표현하고 전체 행을 강한 빨강/노랑으로 칠하지 않는다.
- 오른쪽 inspector: parsed fields, raw RFC message, collector metadata, related device/session/run.
- live tail에서 사용자가 위로 스크롤하거나 텍스트를 선택하면 follow를 멈춘다. `표시 일시정지`는 수집·저장·scenario 실행을 멈추지 않는 **viewer-only 화면 갱신 상태**임을 명확히 표시한다.
- 검색 결과 없음은 `현재 필터와 시간 범위에 일치하는 로그가 없습니다`와 `필터 초기화`, `시간 범위 확대`를 제공한다.
- parse 실패 메시지도 버리지 않고 `Unparsed`로 보존하며 오류 이유를 inspector에서 보여 준다.

### 6.5 SNMP

V1 SNMP 화면은 request-level `Query`만 제공한다. 임의 OID 반복 poll/start-stop/time-series인 `Monitor`는 capability·FR·AC가 없으므로 route/action/placeholder를 만들지 않는다. 반복 KPI는 승인된 profile을 사용하는 NMS Status가 소유한다.

**Query**

- 왼쪽 280px: device/profile, SNMP version, operation(GET/GETNEXT/WALK/SET), OID/MIB browser, timeout/retry.
- 가운데 상단: 선택한 OID 목록과 실행 명령.
- 가운데 하단: 결과 표 `OID`, `Name`, `Index`, `Type`, `Value`, `Units`, `Response time`, `Status`.
- 오른쪽 inspector: raw varbind, enum mapping, MIB source/version, request/response metadata.
- SET은 별도의 `변경 검토` 단계에서 old/new, type, target, rollback 가능 여부를 확인한다.

### 6.6 Flow

- 상단 context: collector, observation point, time range, sampling rate, 마지막 수신.
- 첫 행: bytes, packets, flows, dropped records를 flat metric strip으로 제공하며 각 수치의 기간과 단위를 표시한다.
- 중앙 분할:
  - 위 40%: traffic trend line/stacked area. series는 4~6개 이하; 나머지는 Top N + Other.
  - 아래 60%: flow table `Start`, `Duration`, `Exporter`, `Src`, `Dst`, `Proto`, `Ports`, `Packets`, `Bytes`, `Rate`, `TCP flags`.
- 왼쪽 filter builder는 접을 수 있고 source/destination CIDR, port, protocol, exporter와 decoded schema에 실제 존재하는 application ID/IE만 구조화한다.
- 오른쪽 inspector는 flow record 원문, template ID/version, direction, related device를 보인다.
- Top talker는 horizontal bar, 시간 변화는 line, 분포는 histogram을 쓴다. 모든 수치를 donut/card로 만들지 않는다.
- sampling/drop이 있으면 chart와 run-scoped evidence bundle의 provenance에 경고를 붙여 “완전한 트래픽”처럼 보이지 않게 한다.

### 6.7 NETCONF

- 상단: device/session, server capabilities, datastore(`running/candidate/startup`), lock 상태.
- 왼쪽 260px: backend-approved schema-derived operation과 signed exact XML fixture. 사용자 RPC template 저장·관리 기능은 만들지 않는다.
- 가운데 55%: 요청 editor. `Form / XML` 탭, schema validation, line number, format, variable highlight.
- 오른쪽 45%: 응답 `Tree / XML` 탭. Write transaction에 exact before/after/rollback evidence가 있을 때만 별 transaction summary에서 checksum과 구조화 변경을 보여 주며 일반 baseline Diff 기능으로 확장하지 않는다. 오류는 `error-type`, `error-tag`, `error-path`, `error-message`를 구조화한다.
- 하단 activity pane: send/receive timestamp, duration, message-id, lock/commit history.
- V1 기본 화면은 get/get-config/YANG inventory/notification의 read 작업이다.
- V1 필수 candidate confirmed-commit capability가 build manifest에 구현되고 장비 지원·Lab opt-in·안전 gate가 충족된 경우에만 대상 datastore, before checksum, exact fixture, timer/confirm/cancel 상태와 DUT timeout rollback을 표시한다.
- Candidate regular-commit과 writable-running은 POST-V1이므로 action, disabled control, 도움말 유도, Watchdog 상태 UI를 모두 만들지 않는다.
- 단순 성공 toast 대신 operation row와 transcript에 영구 기록한다.

### 6.8 FTP/TFTP

- 중앙은 전문 파일 도구에 익숙한 dual-pane:
  - 왼쪽 `Local` 파일 목록
  - 오른쪽 `Remote/Server root` 목록 또는 TFTP 대상 정보
- 가운데 action column은 `업로드 →`, `← 다운로드`와 방향을 텍스트로 표시한다.
- 하단 transfer queue: 파일, 방향, 대상, 크기, 진행률, 속도, ETA, checksum, status, retry.
- 상단: protocol, host, port, mode, root, overwrite policy. TFTP에 없는 디렉터리/인증 기능을 가짜로 표시하지 않는다.
- overwrite 전 size/mtime/checksum 차이를 보여 주고 `덮어쓰기/이름 변경/건너뛰기`를 선택한다.
- Plain FTP/TFTP는 `LEGACY_PROTOCOL`로 표시하고 조직 opt-in, warning, lab target, secret policy와 expiry가 유효할 때만 preflight action을 노출한다.
- 부분 성공은 “8개 중 6개 완료, 2개 실패”로 표현하고 실패 항목만 재시도할 수 있다.
- 파일이 0개인 빈 화면과 권한 때문에 list 실패한 오류 화면을 구분한다.

### 6.9 NTP

- `Query`는 target/profile과 단일 실행 action을 제공하고 four timestamps, offset, delay, stratum, leap, reference ID, root delay/dispersion, precision, KoD를 단위와 함께 표시한다.
- 결과 표는 같은 Run 안의 명시적 query sample만 나열한다. Mode-6 peer/association, reach register, ad-hoc jitter·반복 scheduler는 별 capability가 없으므로 표시하지 않는다.
- `Responder`는 virtual clock의 offset/drift/jitter/stratum/leap/KoD/delay/drop/malformed fixture와 lab bind/readiness/lease를 설정한다.
- 오른쪽 inspector는 raw response와 계산 입력을 보인다. Threshold는 scenario assertion evidence가 실제 존재할 때만 그 근거를 표시한다.
- offset 부호, ms/µs 단위를 항상 노출하고 단위 자동 변환 시 tooltip에 원 값을 보인다.
- 로컬 시스템 시각과 장비 시각을 혼동하지 않도록 `Device time / Collector receive time`을 구분한다.
- 임계 초과는 threshold line + 아이콘 + 텍스트로 표시한다.

### 6.10 RADIUS/TACACS+

- 상단 segmented control: `RADIUS / TACACS+`; protocol에 따라 필드가 실제로 바뀐다.
- 왼쪽 320px request composer:
  - 대상/profile, request type
  - user/credential **참조**
  - attribute/AV pair table
  - timeout/retry
- 가운데 trace: `Resolve → Connect/Send → Challenge/Continue → Response → Parse → Assert` 단계와 duration.
- 오른쪽: response attributes, raw packet의 안전한 구조화 표현, assertion.
- shared secret/password는 기본 마스킹하고 일반 copy에서 제거한다. V1의 유일한 export인 run-scoped evidence bundle에도 redacted derivative만 포함하며, 권한 있는 암호화 원본은 spec의 encrypted artifact/key-reference 절차로만 연결한다. “표시”는 권한·목적·만료·감사 정책을 따른다.
- Access-Reject와 전송 실패를 같은 빨간 실패로 합치지 않는다. 전자는 유효한 프로토콜 응답, 후자는 통신 오류다.
- TACACS+의 authentication/authorization/accounting 단계도 별도 상태로 보여 준다.

### 6.11 NMS

- v1 상단 local tabs: `인벤토리(Inventory) / 상태(Status) / 알람(Alarm) / 타임라인(Timeline)`.
- **인벤토리:** 시험 대상 device/endpoint/profile/capability snapshot 표, 검색·column chooser, 선택 상세. Backend가 실제 지원하는 안전한 bulk action만 제공한다. Interface inventory는 별 계약 전 표시하지 않는다.
- **상태:** 장비 reachability, collector/수집기 상태, 마지막 poll/heartbeat, stale 여부와 protocol별 health를 표 중심으로 보여 준다. KPI별 source와 normalization rule을 profile에 고정하고, 동등성 mapping 없는 protocol fallback을 하지 않는다.
- **알람:** filterable table + right details. Severity, active/cleared, first/last seen을 분리하며 v1에 계약되지 않은 acknowledge/assignment mutation을 제공하지 않는다.
- **타임라인:** 장비 상태 변화, 알람, 수집 중단, 시험 실행을 시간순 표로 상관시키고 선택 시 원 이벤트·관련 run으로 이동한다.
- NMS 자체 상태와 대상 장비 상태를 구분한다. collector offline 때문에 “장비 정상” 데이터가 오래된 경우 `Stale since …`를 표시한다.
- NMS poller는 run/lease 범위와 polling budget을 보여 주며 v1에서 24x7 운영 모드로 보이게 하지 않는다.
- 자동 topology 생성·탐색과 alarm assignment는 v1의 명시적 비목표다. Topology는 `POST-V1`의 `CAP.NMS.TOPOLOGY`가 구현되고 독립 acceptance를 통과한 경우에만 graph + 동등한 tree/table 보기와 함께 추가한다. Assignment는 향후 별도 capability와 사용자·소유권·permission·audit·acceptance 계약이 생긴 뒤에만 추가한다. 그 전에는 관련 tab, action, placeholder를 노출하지 않는다.

### 6.12 시나리오 편집기

- 왼쪽 280px: 단계 tree. setup / test / cleanup group과 drag reorder를 제공한다.
- 중앙: 선택 step editor. operation, target selector, inputs, variables, timeout/retry, secret refs.
- 오른쪽: assertion builder, outputs, documentation, validation.
- 하단: validation/errors pane. 오류를 클릭하면 해당 field/step으로 이동한다.
- 상단 command bar: 저장, validate, 구현 기획서 `/v1/preflight`와 같은 `Preflight`, 전체 실행, immutable version 목록, `…`.
- 변수는 `${device.mgmt_ip}`처럼 syntax highlight하고 hover 시 source/type/sample을 보인다.
- inline step card를 쌓지 말고 tree + property editor를 사용한다. 한 화면에서 단계 순서와 상세를 동시에 볼 수 있어야 한다.
- dirty, invalid, saving, saved 상태를 tab과 status bar에 표시한다. 별 동시편집/conflict 상태는 계약 전 만들지 않는다.
- V1에서는 setup·safety·cleanup 문맥을 우회할 수 있는 breakpoint, 임의 선택 step 실행과 partial-run 명령을 노출하지 않는다. 향후 추가하려면 별도 capability, safety 합성, snapshot, cleanup과 acceptance 계약이 먼저 필요하다.

### 6.13 실행 모니터

- 상단: run ID, scenario version, target count, 시작 시각, elapsed, queue/parallelism, 정확한 Run state, 가능한 경우 `실행 취소(Cancel)`.
- 왼쪽: target × step tree. 상태 아이콘과 텍스트, 현재 step 자동 follow. `NOT_APPLICABLE` step은 dash 계열 icon + 전체 단어로 표시하고 pass/fail 분모에서 제외한다.
- 가운데: live step log와 구조화 event timeline.
- 오른쪽: 선택 step 입력/출력/assertion/artifact.
- 전체 progress가 의미 있을 때만 determinate bar를 쓴다. 분모에서는 `NOT_APPLICABLE`을 빼고, 동적 step으로 분모가 바뀌면 `통과 18 · 실패 2 · 판정 불가 1 · 실행 4 · 대기 26 · 해당 없음 7`처럼 상태별 개수를 우선한다.
- 취소 요청을 Engine이 수락하면 정확한 Run state `CANCELLING`을 표시한다. Cleanup의 세부 단계는 persistent activity message로 보이며, 최종 state는 backend 계약의 `CANCELLED` 또는 `ABORTED`를 그대로 표시한다.
- 일부 장비만 실패하거나 증거가 불완전해도 전체를 단순 “실패”로 덮지 않고 summary + per-target 상태를 유지한다. `INCONCLUSIVE`는 `FAILED`와 별도 filter·수치·설명을 갖는다.
- v1 실행 엔진에는 `PAUSED` 상태가 없으므로 run pause/resume 명령이나 상태를 만들지 않는다. Syslog·console의 `표시 일시정지`는 수집·실행을 멈추지 않는 viewer 상태이며 실행 취소와 이름·아이콘·상태 모델을 공유하지 않는다.
- Run state는 `QUEUED / PREFLIGHT / AWAITING_APPROVAL / RUNNING / CANCELLING / PASSED / FAILED / INCONCLUSIVE / ERROR / CANCELLED / ABORTED / ABORTED_ENGINE_CRASH`를 손실 없이 표현한다. `ABORTED_ENGINE_CRASH`는 확정된 독립 terminal state이며 raw state와 reason을 함께 보존한다.

### 6.14 결과·아티팩트

- 첫 행: 정확한 Run state와 reason, duration, scenario/device/build/version, 데이터 완전성, artifact count.
- 왼쪽: step/target 결과 tree; failed/warn만 보기.
- 중앙:
  - `판정`: assertion, expected, actual, delta
  - `증적`: log/XML/file/chart
- 오른쪽: provenance — scenario hash/version, tool version, plugin/collector version, timezone, target snapshot.
- V1의 유일한 파일 내보내기는 `CAP.EVIDENCE.EXPORT.BUNDLE`의 run-scoped `증적 번들 내보내기`다. 포함/제외와 redacted preview를 보여 주며 `SECRET_BEARING` 원본은 기본 제외한다. `CAP.SECURITY.EVIDENCE.PROTECTION`이 구현된 build에서만 별도 권한·목적·만료·감사 승인 후 암호화 blob/key reference를 bundle에 연결하거나 제한 시간 secure viewer로 복호화한다. 평문 원본 export는 제공하지 않는다. 일반 run comparison과 JUnit/CSV/PDF/HTML 및 table/chart별 export는 별 capability·FR·AC 전 action/placeholder가 없다.

### 6.15 실행 preflight·안전 승인

- 상단 context: scenario version/hash, target DUT, 선택한 lab NIC, 실행 owner, 예상 시작·만료 시각.
- readiness 영역은 local bind, firewall scope, remote probe를 **세 개의 행**으로 표시한다. 각 행은 상태 단어, 확인 시각, 실제 endpoint/scope, 실패 이유와 해결 action을 제공한다.
- safety 영역은 class별 표다. 열은 `Class`, `필요 이유`, `정확한 대상`, `Precondition`, `Rollback/Cleanup`, `승인자`, `만료`, `상태`.
- NETCONF path 영역은 기본 read-only 상태와 opt-in confirmed-commit의 DUT timer 계약만 표시한다. POST-V1 regular/writable/Watchdog 행은 아예 생성하지 않는다.
- 단일 빨간 “고위험” badge나 하나의 “모두 승인” checkbox로 class별 통제를 대신하지 않는다.
- preflight 오류 summary를 선택하면 해당 readiness/class 행으로 focus가 이동한다.
- 미구현 capability는 이 화면에 나타나지 않는다. 구현되었으나 장비가 미지원이면 `UNSUPPORTED`, 권한이 없으면 `PERMISSION_DENIED`, 증거·counter·clock이 불충분하면 예상 판정을 `INCONCLUSIVE`로 설명한다.
- 실행 action은 모든 필수 precondition과 class 승인이 유효할 때만 활성화된다. Scenario·parameter·inventory·policy·fixture hash 중 하나라도 바뀌면 전체 승인 상태를 즉시 무효화한다. Target이나 lease 변경은 해당 inventory/parameter/effective-policy hash 변경으로 반영한다.

---

## 7. 디자인 토큰

### 7.1 색상

Windows는 light/dark theme를 지원하고 accent를 중요한 상호작용과 상태에 절제해서 사용한다. [Windows color](https://learn.microsoft.com/en-us/windows/apps/design/signature-experiences/color) 색은 literal 이름이 아니라 semantic token으로 참조한다. Fluent도 neutral, brand, status 등 alias token을 권장한다. [Fluent color tokens](https://fluent2.microsoft.design/color-tokens)

아래는 이 제품의 제안 값이다.

| Token | Light | Dark | 용도 |
|---|---|---|---|
| `color.canvas` | `#F3F3F3` | `#202020` | 앱 배경 |
| `color.surface` | `#FFFFFF` | `#292929` | 주 작업면 |
| `color.surface.subtle` | `#F8F8F8` | `#242424` | toolbar, group header |
| `color.surface.raised` | `#FFFFFF` | `#323232` | popover, menu, dialog |
| `color.text.primary` | `#1B1A19` | `#F5F5F5` | 본문·값 |
| `color.text.secondary` | `#5C5C5C` | `#C8C8C8` | 보조 정보 |
| `color.border.subtle` | `#D1D1D1` | `#454545` | 비필수 구분선 |
| `color.border.strong` | `#8A8A8A` | `#797979` | input 등 식별에 필요한 경계 |
| `color.accent` | `#0067C0` | `#60CDFF` | 선택, 주 동작, link |
| `color.accent.hover` | `#005A9E` | `#7AD7FF` | hover/pressed 변형 |
| `color.selection.bg` | `#E5F1FB` | `#143A4A` | 선택 행/항목 |
| `color.focus` | `#005A9E` | `#60CDFF` | 2px focus ring |
| `color.error` | `#B10E1E` | `#F1707B` | 오류 foreground/icon |
| `color.warning` | `#8A6D00` | `#FCE100` | 경고 foreground/icon |
| `color.inconclusive` | `#6B5D00` | `#F0D75A` | 판정 불가 foreground/icon; warning과 label·icon을 다르게 사용 |
| `color.success` | `#0B6A0B` | `#6CCB5F` | 성공 foreground/icon |
| `color.info` | `#005A9E` | `#60CDFF` | 정보 foreground/icon |

주요 제안 조합을 계산하면 light의 `#1B1A19`/white는 약 17.4:1, `#5C5C5C`/white는 약 6.7:1, white/`#0067C0`은 약 5.7:1, `#6B5D00`/white는 약 6.6:1이다. dark의 `#F5F5F5`/`#202020`은 약 14.2:1, `#60CDFF`/`#202020`은 약 9.1:1, `#F0D75A`/`#292929`는 약 10.1:1이다. 다만 실제 Qt antialiasing, disabled/hover/selection 조합을 모두 자동 검사해야 한다. WCAG 1.4.3은 일반 텍스트 4.5:1, 큰 텍스트 3:1을 요구하고, 1.4.11은 필수 UI 경계·상태에 3:1을 요구한다. [W3C contrast minimum](https://www.w3.org/WAI/WCAG22/Understanding/contrast-minimum), [W3C non-text contrast](https://www.w3.org/WAI/WCAG22/Understanding/non-text-contrast.html)

색상 사용 규칙:

- error/success/warning/info는 넓은 채움보다 icon, 3px indicator, 짧은 label에 우선 적용한다.
- status 배경은 semantic foreground의 8~12% tint를 사용하되 text 대비를 별도 검사한다.
- disabled는 opacity만 낮추지 말고 `QPalette.Disabled` 역할을 정의한다.
- chart category 색과 semantic status 색을 같은 화면에서 혼용하지 않는다.
- red/green은 pass/fail의 유일한 구분이 될 수 없다.
- `FAILED`, `INCONCLUSIVE`, `CANCELLED`, `ABORTED`, `NOT_APPLICABLE`은 색조뿐 아니라 서로 다른 icon, 전체 text label과 reason을 사용한다.

### 7.2 타이포

Windows 11은 Segoe UI Variable을 시스템 글꼴로 사용하며, 보통 regular와 semibold, sentence case, 왼쪽 정렬을 권장한다. 한국어 권장 글꼴로 Malgun Gothic을 제시한다. [Windows typography](https://learn.microsoft.com/en-us/windows/apps/design/signature-experiences/typography)

| Token | 크기/행간 | weight | 용도 |
|---|---:|---:|---|
| `type.caption` | 12/16 | 400 | timestamp 보조, meta |
| `type.data` | 13/18 | 400 | table, tree, dense form |
| `type.body` | 14/20 | 400 | 설명, form label/value |
| `type.body.strong` | 14/20 | 600 | group label, 강조 |
| `type.section` | 16/22 | 600 | pane/section heading |
| `type.subtitle` | 18/24 | 600 | dialog title, 결과 핵심 |
| `type.page` | 20/28 | 600 | page title |
| `type.onboarding` | 28/36 | 600 | 드문 first-use 전체 화면에만 |

- UI: `Segoe UI Variable`, `Malgun Gothic`, `Segoe UI`, sans-serif fallback.
- raw/terminal: `Cascadia Mono` 또는 `Consolas`, `D2Coding` 사용자 선택. 기본 13px/18px.
- 숫자 비교 열은 tabular numeral을 지원하는 글꼴/렌더링을 사용하고 오른쪽 정렬한다.
- ALL CAPS, gradient text, 700 bold 남용을 금지한다.
- 긴 IPv6/OID/경로는 가운데를 임의 생략하지 말고 열별 규칙을 둔다. 전체 값은 tooltip/inspector/copy로 접근한다.

### 7.3 Spacing과 크기

Fluent의 base unit 4px과 Carbon spacing scale을 토대로 다음 ramp만 쓴다. [Fluent layout](https://fluent2.microsoft.design/layout), [Carbon spacing](https://carbondesignsystem.com/elements/spacing/overview/)

| Token | px | 용도 |
|---|---:|---|
| `space.0` | 0 | table cell, edge alignment |
| `space.0.5` | 2 | optical correction, thin gap |
| `space.1` | 4 | icon-label micro gap |
| `space.1.5` | 6 | compact control 내부 보정 |
| `space.2` | 8 | control 간격, cell x padding 최소 |
| `space.3` | 12 | pane 내부, standard cell x padding |
| `space.4` | 16 | section 내부/외곽 |
| `space.6` | 24 | 큰 section 사이 |
| `space.8` | 32 | 드문 큰 구분 |

제안 component size:

- table row: compact 28 / standard 32 / comfortable 40
- tree/nav row: 32 / comfortable 40
- button/input: compact 28 / standard 32 / prominent 36
- icon target: visual 16 또는 20, click target 최소 28×28; 중요한 toolbar는 32×32
- page outer padding: compact window 12, standard 16, 넓은 문서형 설정 화면만 24
- inspector width: min 280, default 340, max는 window의 45%
- splitter handle: 시각 1~2px이더라도 hit area 6~8px

WCAG 2.2의 최소 포인터 타깃은 24×24px이며, 작은 타깃에는 충분한 간격 예외가 있지만 본 제품은 주요 제어 28~32px을 기본으로 한다. [W3C target size minimum](https://www.w3.org/WAI/WCAG22/Understanding/target-size-minimum)

### 7.4 Radius, stroke, elevation

Fluent radius ramp는 0/2/4/8/12px과 circle을 제공한다. [Fluent shapes](https://fluent2.microsoft.design/shapes)

| Token | 값 | 적용 |
|---|---:|---|
| `radius.none` | 0 | nav selection edge, tabs, tables, command bar |
| `radius.small` | 2 | badge, status marker |
| `radius.medium` | 4 | input, button, compact popover item |
| `radius.large` | 8 | dialog, menu/popover outer, first-use panel |
| `radius.xlarge` | 12 | 매우 제한된 teaching panel |
| `stroke.subtle` | 1px | section/table divider |
| `stroke.control` | 1px | input/control boundary |
| `stroke.focus` | 2px | keyboard focus |

Elevation 규칙:

- main content, table, tile: elevation 0
- inspector/toolbar와 content 구분: 1px stroke, shadow 없음
- dropdown/menu/popover: shadow level 8 상당
- modal/dialog: shadow level 16 상당 + backdrop
- tooltip: shadow level 4 상당
- card hover shadow, neon outer glow 금지

Fluent는 elevation을 중요도와 focus의 시각 신호로 설명하면서 Windows에서는 key shadow 대신 stroke를 사용한다고 명시한다. [Fluent elevation](https://fluent2.microsoft.design/elevation)

### 7.5 아이콘과 모션

- 기본 icon visual size 16px, 주요 command 20px. Windows CommandBar도 primary 20px, overflow 16px을 사용한다. [Windows Command bar](https://learn.microsoft.com/en-us/windows/apps/develop/ui/controls/command-bar)
- 한 icon set의 stroke/fill 문법을 유지한다. 플랫폼 theme icon이 명확한 경우 `QIcon.fromTheme()`을 우선하며 Qt 6.7+는 Windows 10/11 native icon library 접근을 지원한다. [Qt QIcon](https://doc.qt.io/qtforpython-6/PySide6/QtGui/QIcon.html)
- 애니메이션은 panel open 160~200ms, selection/focus 80~120ms, dialog 180~240ms 범위의 짧은 상태 변화에만 쓴다.
- live data row를 매번 slide/fade하지 않는다. 차트 변화도 장식 morph보다 새 데이터 위치를 안정적으로 유지한다.
- “Reduce motion” 앱 설정을 제공하고 기본적으로 장식 모션을 0으로 한다.

---

## 8. Dense/professional UI 세부 규칙

### 8.1 밀도 모드

| 속성 | Compact | Standard(기본) | Comfortable |
|---|---:|---:|---:|
| table/tree row | 28 | 32 | 40 |
| control height | 28 | 32 | 36~40 |
| cell x padding | 8 | 12 | 16 |
| pane padding | 12 | 16 | 20 |
| 사용 대상 | 숙련자, 노트북 | 일반 검증 업무 | 터치/저시력/프레젠테이션 |

밀도 모드는 font size를 강제로 줄이는 기능이 아니다. 주로 padding과 row height를 바꾸며, 12px 미만 UI text는 사용하지 않는다.

### 8.2 분할 화면

- `QSplitter`로 list-detail, editor-response, tree-property 구조를 만든다.
- 최소 폭 이하에서는 inspector를 overlay drawer 또는 별도 tab으로 전환한다.
- Splitter 위치는 현재 app session 안에서만 유지하고 `Reset layout`을 제공한다. 영구 layout/preset 저장은 별 settings 계약 전 제공하지 않는다.
- panel이 비어 있을 때도 폭만 차지하는 빈 card를 남기지 않는다.

### 8.3 Command bar

- 화면의 가장 빈번한 2~4개 명령만 항상 보인다.
- destructive/status-changing command는 divider 뒤에 두고 다른 명령과 떨어뜨린다. Fluent도 destructive action을 다른 toolbar 옵션에서 분리하도록 한다. [Fluent Toolbar](https://fluent2.microsoft.design/components/web/react/core/toolbar/usage)
- `Refresh`, `Run`, `Connect`처럼 동사를 일관되게 사용한다.
- icon-only는 `표시 일시정지`, `실행 취소`, `Search`, `More`처럼 보편적인 경우에 한정하되 tooltip과 accessible name에서 서로 다른 동작을 정확히 명명한다.
- 화면 폭이 줄면 label이 사라지는 대신 명령 전체가 overflow로 이동하도록 한다. 애매한 아이콘만 남기지 않는다.

### 8.4 Inspector

- 선택 항목이 없으면 “행을 선택하여 세부 정보 보기”라는 1줄 empty state만 둔다.
- 요약에서 주요 필드 8~12개를 먼저, 나머지는 collapsible `More details`.
- raw는 monospace, line number, wrap toggle, redacted copy와 find를 제공한다. 원본은 artifact index에서 조회하며 별 save action은 없다.
- inspector 안에 또 여러 card를 쌓지 않고 section heading + 1px divider를 사용한다.

---

## 9. Light/Dark/High contrast

### 9.1 모드 정책

- 기본은 `System`, 선택지는 `Light / Dark / System`.
- Qt 6.5+의 `QStyleHints.colorScheme`을 구독해 시스템 light/dark 변경을 반영한다. 앱별 색은 palette 변경 이벤트에서 재계산한다. [Qt QStyleHints](https://doc.qt.io/qtforpython-6/PySide6/QtGui/QStyleHints.html)
- Qt 6.10+에서는 `QStyleHints.accessibility()`의 high-contrast 힌트를 활용하고, 이전 버전/미지원 환경에서는 수동 `High contrast` theme와 Windows 색 대비 테스트를 제공한다.
- console은 앱 theme와 별개로 `Follow app / Light / Dark`를 선택할 수 있지만 기본은 앱을 따른다.

### 9.2 단순 색 반전 금지

- dark mode에서 shadow는 더 약하게, surface 단계는 명도 차로 표현한다.
- status foreground는 dark용 밝은 token을 사용한다.
- selection과 focus를 분리한다: selection은 채움, keyboard focus는 2px ring.
- chart gridline, axis, tooltip, annotation을 mode별로 별도 토큰화한다.
- disabled text도 완전히 사라지지 않게 하되, enabled와 혼동되지 않게 icon/label 상태를 함께 표현한다.

### 9.3 고대비

- 투명도, background image, gradient, shadow에 의미를 맡기지 않는다.
- 1px subtle divider가 사라져도 hierarchy가 유지되도록 heading과 spacing을 병행한다.
- native focus, selection, highlight palette를 존중한다.
- custom-painted chart/terminal/table delegate는 Windows high contrast에서 별도 검증한다.

---

## 10. 접근성 기준

WCAG는 웹 표준이므로 Qt Widgets 앱에 그대로 “인증”되는 것은 아니다. 그러나 contrast, focus, keyboard, 오류, 상태, target size는 유효한 측정 기준이다. Qt의 accessibility bridge와 Windows UI Automation/NVDA로 실제 전달을 확인해야 한다.

### 10.1 시각

- 일반 text 4.5:1 이상, 큰 text 3:1 이상.
- input boundary, selection marker, focus indicator, chart의 필수 선·기호 3:1 이상. [W3C non-text contrast](https://www.w3.org/WAI/WCAG22/Understanding/non-text-contrast.html)
- 색 외에 text/icon/shape를 병행한다.
- 100/125/150/175/200% 배율에서 잘림, 겹침, unreachable control이 없어야 한다. Qt 6은 Windows display scale을 자동 사용하고 Per-Monitor DPI Aware V2가 기본이다. [Qt High DPI](https://doc.qt.io/qt-6/highdpi.html)
- 200% font/scale에서도 핵심 작업을 수행할 수 있게 splitter/scroll/stacked layout을 검증한다.

### 10.2 Keyboard와 focus

- 모든 interactive element는 Tab 또는 명시된 composite widget arrow navigation으로 접근한다.
- focus 순서는 화면의 시각/업무 순서와 일치한다. WCAG 2.4.3도 의미와 작동에 맞는 순차 focus를 요구한다. [W3C focus order](https://www.w3.org/WAI/WCAG22/Understanding/focus-order.html)
- focus indicator를 제거하지 않는다. 최소 2px, 인접 색 대비 3:1을 목표로 한다. [W3C focus visible/appearance](https://www.w3.org/WAI/WCAG22/Understanding/focus-appearance.html)
- selection과 focus를 같은 파란 배경 하나로 표현하지 않는다.
- dialog open 시 제목/첫 오류 또는 첫 의미 있는 control로, close 시 호출한 control로 focus를 돌린다.
- toolbar 안은 Tab으로 그룹에 진입한 뒤 arrow key로 이동하는 composite pattern을 적용하거나, 최소한 일관된 Tab 순서를 유지한다.

### 10.3 Screen reader와 이름

- text 없는 icon button은 `setAccessibleName()`을 반드시 설정하고, description은 “무엇을 하는지” 설명한다. Qt도 icon-only widget에는 짧은 accessible name이 필요하다고 명시한다. [Qt QWidget accessibility properties](https://doc.qt.io/qtforpython-6/PySide6/QtWidgets/QWidget.html)
- built-in widget을 우선해 Qt가 제공하는 역할·상태·값을 활용한다. custom widget이면 `QAccessibleInterface`/`QAccessibleWidget` 구현을 검토한다. [Qt QAccessible](https://doc.qt.io/qtforpython-6/PySide6/QtGui/QAccessible.html)
- status badge는 “3”만 읽지 않고 `실패한 실행 3개`처럼 이름을 제공한다.
- live log/terminal은 새 줄마다 screen reader를 폭주시켜서는 안 된다. `새 메시지 24개`, `연결 끊김` 같은 중요 상태만 announce하고, 사용자가 live announcements를 끌 수 있게 한다.
- chart에는 제목·요약·축/단위와 동일 데이터 표를 제공한다.

### 10.4 Form과 오류

- 모든 field에는 persistent visible label과 필요 시 format/example을 둔다. WCAG 3.3.2는 기대 입력을 알 수 있는 label/instruction을 요구한다. [W3C labels or instructions](https://www.w3.org/WAI/WCAG22/Understanding/labels-or-instructions.html)
- 오류는 border color뿐 아니라 field 아래 text로 식별한다. [W3C error identification](https://www.w3.org/WAI/WCAG22/Understanding/error-identification.html)
- correction이 알려져 있으면 해결 제안을 제공한다. [W3C error suggestion](https://www.w3.org/WAI/WCAG22/Understanding/error-suggestion.html)
- 여러 오류가 있으면 form 상단 error summary + field inline error를 동시에 제공하고, summary 항목을 클릭하면 해당 field로 이동한다. GOV.UK도 validation error에 summary와 개별 field error를 함께 쓰도록 한다. [GOV.UK error summary](https://design-system.service.gov.uk/components/error-summary/)

### 10.5 검증 환경

- Windows 11 light/dark/high contrast
- 100%, 125%, 150%, 200% display scale
- keyboard-only
- NVDA 최신 안정 버전 + Windows Narrator 보조 확인
- 색각 시뮬레이션과 grayscale
- 1366×768, 1920×1080, ultrawide, multi-monitor 서로 다른 DPI
- 한국어/영어, 긴 장비명, IPv6, 긴 OID/XML namespace

---

## 11. 상태·오류·빈 화면

### 11.1 공통 상태 어휘

| 종류 | 상태 | 표시 |
|---|---|---|
| 연결 | 연결 안 됨, 연결 중, 인증 중, 연결됨, 재연결 중, 종료 중, 실패 | icon + text + 마지막 변경 시각; 연결됨만 green |
| 실행(Run) | `QUEUED`, `PREFLIGHT`, `AWAITING_APPROVAL`, `RUNNING`, `CANCELLING`, `PASSED`, `FAILED`, `INCONCLUSIVE`, `ERROR`, `CANCELLED`, `ABORTED`, `ABORTED_ENGINE_CRASH` | exact state + reason + icon + 시각 + progress/개수; 임의 상태를 추가하지 않음 |
| Step | `PENDING`, `READY`, `RUNNING`, `PASSED`, `FAILED`, `INCONCLUSIVE`, `ERROR`, `TIMED_OUT`, `SKIPPED`, `NOT_APPLICABLE`, `CANCELLED` | exact state + reason. `SKIPPED`와 `NOT_APPLICABLE`은 서로 다른 full label/reason으로 표시하고 pass 분모에서 제외; `TIMED_OUT`은 `timeout_owner=DUT|TOOL|EVIDENCE` 표시 |
| Capability | 구현됨, `UNSUPPORTED`, 권한 부족, 선행 조건 미충족 | capability ID, 근거, 영향을 받는 action, 해결 방법 |
| Listener readiness | `LOCAL_BOUND`, `FIREWALL_SCOPED`, `REMOTE_PROBE_VERIFIED/UNVERIFIED`와 각 실패 상태 | 세 행을 독립 표시; 전체 `Ready` 하나로 축약하지 않음 |
| 데이터/뷰어 | Live, 표시 일시정지, Stale, Partial, Sampled, Dropped, Disconnected | 마지막 수신, 누락/샘플링 수치, source health |
| 문서 | Clean, Modified, Saving, Saved, Invalid | tab marker + status text |

v1 Run vocabulary에는 `PAUSED`가 없다. 표시 일시정지는 log/console/table viewer의 화면 갱신 상태일 뿐이며 수집, durable write, scenario, worker에 영향을 주지 않는다. 취소가 수락되면 `CANCELLING`을 표시하고 cleanup 세부 단계는 activity message로 표현한다.

Run 종료 의미는 다음처럼 구별한다. 최종 reason code와 세부 전이는 `NETVERIFY_STUDIO_PROJECT_SPEC.md`를 따른다.

| 상태 | UI 의미 | 금지되는 오해 |
|---|---|---|
| `PASSED` | 모든 필수 precondition·oracle·증거 완전성을 충족 | 일부 step 성공만으로 표시 금지 |
| `FAILED` | 시험 환경과 도구는 유효하고 대상 결과가 oracle 위반 | 증거 손실·환경 불명확을 실패로 단정 금지 |
| `INCONCLUSIVE` | counter, raw linkage, clock, collector health 등 필수 근거 부족으로 판정 불가 | 성공률의 pass 또는 fail 분모에 조용히 포함 금지 |
| `ERROR` | worker, oracle, schema, storage 등 도구 자체 오류 | DUT의 기능 실패로 합산 금지 |
| `CANCELLED` | 승인된 사용자 취소 뒤 mandatory cleanup이 성공해 종료 | 시스템/policy stop, `PAUSED` 또는 단순 실패와 혼합 금지 |
| `ABORTED` | safety/precondition/engine 정책에 따른 비정상 중단; reason 필수 | 사용자 취소와 혼합 금지 |
| `ABORTED_ENGINE_CRASH` | Engine crash로 중단된 확정 terminal state | 일반 `FAILED` 또는 `ABORTED`로 축약 금지 |
| Step `NOT_APPLICABLE` | 대상·capability·조건상 해당 step이 적용되지 않음 | `PASSED`, `SKIPPED`, `UNSUPPORTED`와 혼합 금지 |

### 11.2 빈 화면 유형

Carbon은 no data, user action/no results, error management를 구분하고, 비어 있는 원래 영역 안에 다음 행동을 제공하도록 한다. [Carbon empty states](https://carbondesignsystem.com/patterns/empty-states-pattern/)

| 상태 | 예시 copy | Primary action | Secondary |
|---|---|---|---|
| Loading | `Syslog listener를 준비하는 중입니다 · Firewall 확인 단계` | `취소`(지원 시) | activity 보기 |
| 첫 사용 | `아직 등록된 장비가 없습니다` | `장비 추가` | `CSV 가져오기` |
| 정상적으로 0건 | `선택한 기간에 경고가 없습니다` | 없음 | 기간 변경 |
| 검색/필터 0건 | `현재 필터에 맞는 Syslog가 없습니다` | `필터 초기화` | 시간 범위 확대 |
| Disconnected | `장비와 연결이 끊겼습니다 · transcript는 보존되었습니다` | `재연결` | 저장된 증적 보기 |
| Permission denied | `이 자격 증명으로 running datastore를 수정할 수 없습니다` | `읽기 전용으로 계속` 또는 `권한 요청 안내` | 정책 상세 |
| Unsupported | `선택한 장비는 이 capability를 광고하지 않습니다` | 지원 profile 선택 | capability 근거 |
| Partial | `8개 대상 중 6개 완료, 2개는 응답하지 않았습니다` | 실패 항목 재시도 | 완료 항목 보기 |
| Inconclusive | `필수 drop counter를 확인할 수 없어 판정할 수 없습니다` | preflight 다시 실행 | 누락 증거 보기 |
| 연결 필요 | `SNMP 결과를 가져오려면 장비 프로필을 선택하세요` | `프로필 선택` | 새 프로필 |
| 시스템 오류 | `Collector에서 Flow 데이터를 가져오지 못했습니다` | `재시도` | activity log |
| 구성 오류 | `Flow template이 없어 record를 해석할 수 없습니다` | `Template 상태 보기` | raw record |
| 삭제/완료 후 빈 상태 | `선택한 transfer가 모두 완료되어 queue가 비었습니다` | 없음 | 완료 내역 보기 |

빈 화면에 장식 일러스트가 꼭 필요하지 않다. 작은 영역은 text만 쓰며, 같은 화면에 여러 empty widget이 있으면 primary button이 반복되지 않게 한다.

### 11.3 오류 메시지 구조

1. **제목:** 무엇을 못했는가 — `NETCONF 요청을 보내지 못했습니다`
2. **이유:** 사용자에게 의미 있는 원인 — `SSH subsystem을 열기 전에 세션이 종료되었습니다`
3. **다음 행동:** `다시 연결`, `프로필 편집`, `원문 보기`
4. **진단 정보:** error code, exception, stack trace, correlation ID는 접힌 상세에 둔다.

Carbon notification 지침도 오류 제목에 중단된 작업을 말하고, body에는 필수 해결 행동을 넣도록 한다. [Carbon Notification](https://carbondesignsystem.com/components/notification/usage/)

### 11.4 알림 채널

| 채널 | 사용 |
|---|---|
| field inline | 특정 입력 오류 |
| pane inline banner | 현재 작업을 막거나 영향을 주는 오류/경고 |
| status bar | 연결, background job, 비차단 진행 |
| toast | 짧은 비차단 확인. 같은 현재-session 작업의 persistent pane/status에서도 재확인 가능해야 함 |
| modal | 되돌리기 어렵거나 보안/대상 확인이 필요한 결정 |
| current activity pane | 현재 session의 장기 작업과 background 실패. 별 durable history 기능으로 확장하지 않음 |

오류를 toast로만 전달하지 않는다. actionable/critical message는 사용자가 해결하거나 닫을 때까지 지속한다.

---

## 12. 로그·테이블·차트·콘솔 규칙

### 12.1 로그

- timestamp는 `YYYY-MM-DD HH:mm:ss.SSS`와 timezone을 column header 또는 status에 명시한다. 필요 시 device time/receive time을 별도 열로 둔다.
- structured field와 raw message를 모두 보존한다.
- 기본 no-wrap, 한 줄 row, 전체 message는 inspector. 사용자가 wrap을 켤 수 있다.
- severity 순으로 자동 재정렬하지 않는다. live log는 시간 순서를 유지하고 filter로 줄인다.
- regex/case/whole word toggle, match count, next/previous, highlight를 제공한다.
- `표시 일시정지`와 `수집 중지`를 다른 명령·아이콘·copy로 표현한다. 전자는 viewer-only이며 수집·저장·Run state를 바꾸지 않는다.
- ring buffer 제한, 현재 buffer/전체 received/drop count를 보여 준다.
- collector health 또는 stage counter가 불명확하면 “0건”을 정상으로 단정하지 않고 `PARTIAL` 또는 `INCONCLUSIVE` 근거를 함께 표시한다.
- Copy는 현재 selection/filtered/all 범위를 명시하고 secret을 redaction한다. 파일 내보내기는 결과 화면의 run-scoped evidence bundle만 사용한다.
- `QPlainTextEdit`는 큰 plain text와 log viewer에 최적화되어 있고 `setMaximumBlockCount()` + `appendPlainText()`가 효율적인 log viewer를 만든다고 Qt가 설명한다. 단, 열·sorting이 필요한 Syslog는 table model을 쓰고 raw transcript에만 `QPlainTextEdit`를 쓴다. [Qt QPlainTextEdit](https://doc.qt.io/qtforpython-6/PySide6/QtWidgets/QPlainTextEdit.html)

### 12.2 데이터 테이블

Carbon의 data table 지침은 row hover, search, tri-state sort, pagination, global toolbar, selection 후 batch action, inline/overflow action, skeleton loading을 구체적으로 제공한다. [Carbon data table](https://carbondesignsystem.com/components/data-table/usage/)

본 제품 공통 규칙:

- header 고정, 첫 식별 열 1~2개 freeze 옵션.
- sort는 unsorted/ascending/descending을 표시하고 현재 sort 열·방향을 screen reader에도 제공한다.
- column resize/reorder/hide와 `Reset columns`를 제공하되 V1에서 별도 영구 view preset을 저장하지 않는다.
- 숫자 오른쪽, text 왼쪽, 상태 중앙 또는 왼쪽, timestamp는 일정 폭.
- 단위를 cell마다 반복하기보다 header에 쓰되 단위가 혼합되면 cell에 표시한다.
- selection, hover, keyboard focus, current row를 구분한다.
- 상태 열은 backend enum을 손실 없이 text로 노출한다. `FAILED`, `INCONCLUSIVE`, `ABORTED`, `CANCELLED`, `NOT_APPLICABLE`, `UNSUPPORTED`를 모두 같은 회색/빨간 badge로 축약하지 않는다.
- 전체 row click은 “상세 보기”만 수행하고, 파괴적 action은 별도 버튼/menu.
- 3개 미만의 자주 쓰는 row action은 inline icon, 그 이상은 overflow. keyboard focus 때도 나타난다.
- multi-select 시 toolbar가 batch action mode로 바뀌며 선택 수를 명시한다.
- data 없음이면 빈 table header를 screen reader가 모두 읽게 두지 말고 해당 영역을 empty state로 교체한다. Carbon도 이 방식을 권한다.
- pagination이 실제 데이터 query 경계이면 사용하고, 단순히 UI를 카드 여러 페이지로 나누는 장식은 금지한다.

### 12.3 차트

Carbon은 먼저 시각화의 목적을 정한 뒤 chart type을 선택하라고 한다. [Carbon chart types](https://carbondesignsystem.com/data-visualization/chart-types/) 축과 label은 chart 해석의 필수 맥락이며 단순한 descriptor와 metric을 사용한다. [Carbon axes and labels](https://carbondesignsystem.com/data-visualization/axes-and-labels/)

| 질문 | chart | 이 제품 예 |
|---|---|---|
| 시간에 따라 어떻게 변했나 | line/area | NTP offset, `CAP.NMS.STATUS`의 구성된 KPI series, collector health |
| 무엇이 큰가/순위는 | horizontal bar | top talker, 실패 많은 장비 |
| 분포는 | histogram/box plot | response time, jitter |
| 두 수치 관계는 | scatter | loss vs latency |
| 구성 비율은 | stacked bar; donut은 항목이 매우 적을 때만 | protocol traffic share |
| 관계/경로는 | topology graph + table | `POST-V1`의 `CAP.NMS.TOPOLOGY`; v1에서는 비노출 |

규칙:

- chart title, time range, units, timezone, source를 표시한다.
- y-axis를 잘라 비교를 과장하지 않는다. 불가피한 non-zero baseline은 명시한다.
- missing/gap/stale을 0으로 채우거나 선으로 연결하지 않는다.
- partial·unknown·inconclusive 구간은 gap/pattern + text annotation으로 표시하고, chart 아래 summary에서 누락 이유와 영향 범위를 제공한다.
- 실제 assertion threshold와 event provenance가 있을 때만 annotation을 제공한다.
- 범례는 series 이름과 현재 visibility를 보이며 keyboard로 toggle할 수 있어야 한다. 좁은 dashboard에서는 위/아래 legend를 둘 수 있다. [Carbon legends](https://carbondesignsystem.com/data-visualization/legends/)
- category 색은 접근성용 palette를 사용하고 line pattern/marker를 병행한다. Carbon palette도 accessibility와 조화를 목적으로 한다. [Carbon color palettes](https://carbondesignsystem.com/data-visualization/color-palettes/)
- tooltip만이 정확한 값의 유일한 경로가 되면 안 된다. selection/inspector/table로 값에 접근한다.
- 모든 chart에 `데이터 표 보기`를 제공한다. Chart별 CSV export는 별 capability 전 제공하지 않는다.
- 3D, gauge 남발, pie 8조각, dual axis 남용, gradient fill, shadow는 금지한다.

### 12.4 콘솔

- 기본 13~14px monospace, 1.35~1.45 line height, 사용자 zoom.
- terminal cursor와 앱 keyboard focus ring을 구분한다.
- selection, redacted copy, paste, find, next/previous와 clear viewport를 제공한다. Transcript는 필수 증적으로 이미 보존되며 별 save/export action은 없다.
- `Clear`는 원격 장비 출력/감사 기록을 삭제하지 않고 viewport만 지운다는 tooltip을 둔다.
- auto-follow는 manual scroll/selection에서 멈추고 명시적으로 resume한다.
- bracketed paste/대량 paste는 여러 줄과 민감 명령 여부를 검토하는 옵션을 둘 수 있다.
- password prompt에서는 local echo/command history 기록을 방지한다.
- ANSI 16/256 colors를 light/dark contrast-safe palette로 remap하고 사용자 원색 보존 옵션을 제공한다.
- 연결 끊김 시 terminal 위를 modal로 덮지 말고 persistent inline bar + `재연결`을 둔다. transcript는 계속 선택/복사 가능해야 한다.
- screen reader 사용자를 위해 viewport text 접근, 상태 별도 announcement, 새 출력 announcement rate 제한을 제공한다.

---

## 13. PySide6 구현 가이드

### 13.1 Shell과 layout

- `QMainWindow`를 사용해 `QMenuBar`, `QToolBar`, `QStatusBar`, `QDockWidget`의 데스크톱 표준 행동을 활용한다.
- center는 `QStackedWidget` 또는 route별 page host, workspace 문서는 `QTabWidget(documentMode=True, movable=True, tabsClosable=True)`로 관리한다.
- navigation은 `QTreeView` + custom model/delegate 또는 접근성이 검증된 list/tree 조합으로 만든다. 각 group은 heading이며 현재 selection을 명확히 표시한다.
- inspector/activity는 `QDockWidget` 또는 `QSplitter` child로 구현한다. detach가 업무에 도움 될 때만 floating을 허용한다.
- Toolbar/dock layout은 현재 process session 안에서만 유지하고 app restart에는 token 기반 default layout을 사용한다. 영구 `saveState()/restoreState()`와 migration은 별 settings capability 전 구현하지 않는다.
- native title bar와 표준 window control을 유지한다. frameless custom title bar는 Windows snap, DPI, keyboard, accessibility 회귀 비용이 크므로 명확한 요구가 없으면 피한다.

권장 UI 모듈 구조:

```text
ui/
  shell/            # main window, navigation, workspace tabs, activity
  foundations/      # tokens, palette, typography, icons, density
  components/       # command bar, status, empty state, error summary
  data_views/       # table, tree, log, raw viewer, chart shell
  features/         # devices, console, syslog, snmp, flow, ...
  accessibility/    # names, announcements, focus helpers, audits
```

### 13.2 Token과 theme

- Python token 객체/JSON을 단일 source of truth로 두고 QPalette, QSS, delegate paint에 같은 값을 전달한다.
- literal hex를 feature별 QSS에 반복하지 않는다.
- `QPalette`의 `Window`, `WindowText`, `Base`, `AlternateBase`, `Text`, `Button`, `ButtonText`, `Highlight`, `HighlightedText`, `PlaceholderText`, `Link`, `Disabled` group을 완전하게 정의한다.
- Qt도 hard-coded 색보다 palette role을 사용하고 Active/Inactive/Disabled group을 정의하라고 강하게 권장한다. [Qt QPalette](https://doc.qt.io/qtforpython-6/PySide6/QtGui/QPalette.html)
- QSS는 구조적 component style에만 쓰고, 데이터/상태별 수천 cell style은 delegate가 paint한다.
- dynamic property(`severity`, `state`, `density`)는 제한된 component에만 사용하고 전체 application repolish를 live event마다 호출하지 않는다.
- `QStyleHints.colorSchemeChanged`와 application palette change를 처리한다.

### 13.3 Table/model-view

- 대량 데이터는 `QTableWidget`에 cell item/widget를 채우지 말고 `QAbstractTableModel + QTableView`를 사용한다.
- filter/sort는 `QSortFilterProxyModel`; type-aware `lessThan()`과 role을 구현한다. 이 proxy는 원본 데이터를 복제하지 않고 view용 index mapping으로 sort/filter한다. [Qt QSortFilterProxyModel](https://doc.qt.io/qtforpython-6/PySide6/QtCore/QSortFilterProxyModel.html)
- 상태 icon, severity bar, progress, compact action은 `QStyledItemDelegate`로 paint/editor를 구현한다. cell마다 QWidget을 넣지 않는다.
- append는 batch `beginInsertRows/endInsertRows`, reset은 전체 schema 변경처럼 불가피할 때만 사용한다.
- background thread가 model API를 직접 호출하지 않는다. Qt는 `QAbstractTableModel`이 thread-safe하지 않으며 background 결과를 queued connection으로 GUI thread에서 적용하라고 명시한다. [Qt QAbstractTableModel](https://doc.qt.io/qtforpython-6/PySide6/QtCore/QAbstractTableModel.html)
- 매우 큰 dataset은 server-side query/page/windowing과 표시 model을 분리한다.

### 13.4 Background 작업과 실시간 수집

- UI process에서 DUT protocol network I/O, parser, DB write, 대량 filter 또는 evidence-bundle 생성을 실행하지 않는다. Protocol 연결과 외부 입력 parse는 구현 기획서 §8의 Engine/worker process 경계를 따른다.
- UI의 지속 I/O는 인증된 local Engine API/WebSocket뿐이며 qasync로 Qt event loop에 통합한다. `QObject + QThread`를 protocol worker 대용으로 사용하지 않는다.
- `QThreadPool/QRunnable`은 DB·network·vault에 접근하지 않고 deadline/cancel이 검증된 presentation-only 계산에만 제한한다. 대량 filter와 run-scoped bundle 생성은 Engine worker로 요청한다.
- Engine API 결과는 qasync callback 또는 Signal/Slot의 queued connection으로 GUI thread에 전달한다. Qt는 receiver object의 thread context에서 queued slot이 실행되어 GUI update에 유용하다고 설명한다. [Qt Signals and Slots](https://doc.qt.io/qtforpython-6/tutorials/basictutorial/signals_and_slots.html), [Qt QThread](https://doc.qt.io/qtforpython-6/PySide6/QtCore/QThread.html)
- UI append 주기는 건별이 아니라 50~100ms batch를 시작점으로 부하 시험 후 조정한다.
- queue depth, dropped/sampled events, last update를 model 상태로 노출한다.
- Run cancel은 Engine API로 요청하고 worker process의 cooperative cleanup/Job Object 정책을 따른다. UI-local bounded task도 cancel token을 사용하며 thread `terminate()`는 금지한다. Qt 역시 `terminate()`를 위험하고 비권장이라고 설명한다. [Qt QThread](https://doc.qt.io/qtforpython-6/PySide6/QtCore/QThread.html)

### 13.5 Log/raw editor

- transcript/raw log는 `QPlainTextEdit(readOnly=True, lineWrapMode=NoWrap)`와 `setMaximumBlockCount()`를 사용한다.
- XML/JSON/CLI keyword는 `QSyntaxHighlighter`; 의미 전달은 색만 쓰지 않고 구조/tree view와 병행한다.
- line number gutter, bookmark, search match는 custom extra selection/paint로 구현하되 accessibility text는 원문에 유지한다.
- raw viewer의 제한 이전 데이터는 disk-backed artifact에 보존하고 “표시 버퍼”와 “저장 기록”을 구분한다.

### 13.6 접근성 구현

- built-in controls의 text/label association을 활용한다.
- icon-only `QToolButton`, custom status, chart, terminal에 `accessibleName`, `accessibleDescription`, 필요 시 custom `QAccessibleInterface`를 구현한다.
- 상태 변경 시 `QAccessible.updateAccessibility()`를 사용하되 live log 건별 이벤트는 제한한다.
- custom-painted delegate의 상태 text는 model `AccessibleTextRole` 또는 노출 가능한 display/tooltip/description으로 제공한다.
- focus policy와 tab order를 page 단위로 명시한다.
- automated accessibility ID에는 `accessibleIdentifier`를 안정적으로 부여한다.

### 13.7 DPI와 multi-monitor

- Qt 6의 기본 Per-Monitor DPI V2를 끄지 않는다.
- geometry는 logical pixel 기준으로 두고 pixmap/icon은 high-DPI asset/SVG를 사용한다.
- 화면 간 이동 시 splitter, popup, tooltip, custom paint가 새 DPR에 맞는지 검증한다.
- `QT_SCALE_FACTOR=1.25/1.5/2`는 CI/수동 스크린샷 테스트에만 사용하고 사용자 설정을 강제하지 않는다. [Qt High DPI](https://doc.qt.io/qt-6/highdpi.html)

### 13.8 성능 수용 목표(프로젝트 제안)

아래는 표준 값이나 release protocol SLA가 아니라 테스트 가능한 **UI 제품 목표의 출발점**이다. 처리량·loss·retention의 최종 수치와 측정 topology는 `NETVERIFY_STUDIO_PROJECT_SPEC.md`가 우선한다.

- GUI thread에서 100ms를 넘는 blocking 구간 0개.
- Core Ultra 7 155H/RAM 32 GB의 spec §18.2 mixed-load에서 입력 event→첫 visible response p95 150ms 이하, live table scroll frame interval p95 50ms 이하, console keypress→local echo p95 50ms 이하를 시작 목표로 측정한다.
- 기본 표시 ring buffer 100,000 log rows/lines 상당, 사용자 조정 가능; 원문 artifact는 별도 보존.
- Syslog 25,000 msg/s 또는 Flow 5,000 datagram/s의 10초 burst에서 UI는 200 row/s만 sampling하고 ingest/drop counter와 표시 건수의 관계를 정확히 설명한다.
- 100k rows에서 sort/filter가 길어지면 진행/취소를 제공하고 background/server-side로 이동.
- app cold start 시 shell을 먼저 보여 주고 plugin/collector 초기화 상태를 activity에 표시.

### 13.9 capability·state·safety 계약 어댑터

- backend schema에서 생성하거나 version pin한 enum/model을 사용하고 UI 문자열로 state를 추론하지 않는다.
- `CapabilityRegistry`는 `capability_id`, implementation/acceptance 상태, target role/profile, permission, precondition과 evidence reference를 제공한다. route와 `QAction`은 이 registry에서 파생한다.
- Capability 상태는 spec의 `planned`, `implemented`, `interop-verified`, `experimental`, `unsupported`를 그대로 표시한다. `experimental`은 lab opt-in과 경고가 있어야 하며 `implemented` 또는 `interop-verified`처럼 지원 완료 수에 합산하지 않는다.
- 제품 미구현 capability는 action과 route를 만들지 않는다. 구현되었으나 현재 context에서 unavailable인 action만 disabled로 두고 `accessibleDescription`과 근접한 inline reason으로 해결 조건을 제공한다.
- Run/Step state mapping은 exhaustive test를 둔다. 알 수 없는 새 backend state가 오면 `FAILED`나 `PASSED`로 강등하지 않고 `알 수 없는 상태 · 원문 값`을 persistent error로 보여 주며 상위 계약 검토를 요구한다.
- `ABORTED_ENGINE_CRASH`는 동반 구현 기획서가 확정한 독립 enum이다. View model은 normalized label과 raw state/reason을 둘 다 보존한다.
- `SafetyApprovalModel`은 단일 severity field가 아니라 class row collection이다. class별 target/precondition/approval/expiry가 바뀌면 model signal로 실행 action을 즉시 재평가한다.
- `ListenerReadinessModel`은 local bind, firewall, remote probe를 별 field와 timestamp로 가진다. 하나가 성공했다고 다른 둘을 추정하지 않는다.
- 상태 icon/text/accessibility mapping은 semantic token registry에 한 번만 정의하고 table delegate, inspector, toast, evidence-bundle summary가 같은 어휘를 사용한다.

---

## 14. 검수 체크리스트

### 14.1 IA와 작업

- [ ] 왼쪽 최상위 항목은 5~7개 작업군이며 모든 프로토콜을 2단계 안에 찾을 수 있다.
- [ ] 현재 장비·세션·run·time range가 해당 화면에서 보인다.
- [ ] navigation selection과 workspace tab이 서로 다른 역할로 보인다.
- [ ] 설정은 하단 고정이고, 실행 중 작업은 화면 이동 후에도 찾을 수 있다.
- [ ] 주요 작업 10개를 1366×768에서 불필요한 scroll 없이 시작할 수 있다.
- [ ] navigation·command·state가 v1 backend capability manifest와 일치하고 미구현 placeholder가 없다.
- [ ] v1 NMS에는 Inventory/Status/Alarm/Timeline만 있고 topology·assignment 관련 route/action/placeholder가 없다.
- [ ] 구현된 capability가 현재 장비에서 unsupported이거나 permission/precondition이 부족한 경우에만 비활성 action과 해결 방법이 보인다.

### 14.2 AI-slop 시각 감사

- [ ] 장식용 보라/파랑 gradient가 없다.
- [ ] 장식 glow, glassmorphism, blurred orb, gradient text가 없다.
- [ ] 카드 중첩이 없고, 각 card는 독립적 단일 주제/행동이라는 이유가 있다.
- [ ] 표로 비교해야 할 반복 데이터를 카드 grid로 만들지 않았다.
- [ ] page title은 20px 기본이며 28px 이상은 rare onboarding에만 쓴다.
- [ ] spacing/radius/color/font 값이 token에 존재한다.
- [ ] icon은 한 계열이고 emoji를 기능 icon으로 쓰지 않는다.
- [ ] 한 pane/scope에 primary filled action이 1개를 넘지 않는다.
- [ ] 모션은 상태/공간 변화를 설명하며 장식 반복 animation이 없다.
- [ ] pill은 tag/filter/status처럼 compact한 문법에만 쓰이며 일반 container/button/heading을 pill로 만들지 않았다.

### 14.3 밀도와 계층

- [ ] Compact/Standard/Comfortable에서 row·control 높이가 일관된다.
- [ ] 같은 table의 숫자, 단위, timestamp가 정렬된다.
- [ ] group 내부 간격과 group 사이 간격이 구분된다.
- [ ] inspector와 section에 불필요한 box/shadow가 없다.
- [ ] 1366×768에서 핵심 데이터가 큰 header 아래로 밀리지 않는다.
- [ ] ultrawide에서 콘텐츠를 무작정 늘리지 않고 의미 있는 pane/column을 사용한다.

### 14.4 Component 상태

- [ ] button/input/table row/tab/nav에 enabled, hover, pressed, focus, selected, disabled가 정의되어 있다.
- [ ] focus와 selection을 구별할 수 있다.
- [ ] disabled 이유 또는 선행 조건을 알 수 있다.
- [ ] long label/IPv6/OID/XML/한국어·영어에서 clipping 정책이 일관된다.
- [ ] toolbar overflow에서 icon과 text label이 보인다.
- [ ] destructive action은 다른 명령과 분리되고 대상/영향을 확인한다.

### 14.5 데이터 상태

- [ ] loading, first-use empty, valid zero, no result, partial, disconnected, stale, permission denied, unsupported, inconclusive, parse error, timeout, cancel 상태 fixture가 있다.
- [ ] spinner만으로 2초 이상 작업을 표현하지 않는다.
- [ ] 오류는 무엇/왜/다음 행동/상세 순서다.
- [ ] 오류 toast가 사라져도 activity/result에서 찾을 수 있다.
- [ ] live/표시 일시정지/수집 중지/stale/dropped/sampled를 구분한다.
- [ ] 표시 일시정지가 viewer 상태로만 쓰이고 v1 Run 상태·명령에는 pause/resume이 없다.
- [ ] 모든 Run state와 reason을 손실 없이 표시하고 `INCONCLUSIVE`를 `FAILED`나 `PASSED`로 축약하지 않는다.
- [ ] Step `NOT_APPLICABLE`이 full label과 reason으로 보이고 pass/fail 분모에서 제외된다.
- [ ] 부분 성공을 전체 성공/실패 하나로 덮지 않는다.

### 14.6 접근성

- [ ] 본문 text 4.5:1, 큰 text·필수 UI 경계 3:1 이상이다.
- [ ] 모든 기능을 keyboard-only로 완료할 수 있다.
- [ ] focus indicator가 모든 theme/selection 위에서 보인다.
- [ ] 중요한 target은 최소 28×28px, 모든 target은 WCAG 24×24/spacing 기준을 만족한다.
- [ ] icon-only control에 accessible name과 tooltip이 있다.
- [ ] status가 색만으로 전달되지 않는다.
- [ ] field label, inline error, error summary가 연결된다.
- [ ] NVDA에서 page title, table header/sort, status, dialog, error가 의미 있게 읽힌다.
- [ ] live log가 screen reader를 폭주시킬 수 없고 announce를 제어할 수 있다.
- [ ] chart마다 text summary와 동일 데이터 표가 있다.
- [ ] 100/125/150/200% DPI 및 Windows high contrast에서 핵심 작업이 가능하다.

### 14.7 표·로그·차트·콘솔

- [ ] table search/filter/sort/column 설정/selection/copy가 keyboard로 동작한다.
- [ ] cell마다 QWidget을 만들지 않고 model/delegate를 사용한다.
- [ ] raw와 parsed view가 서로 연결되며 원문을 잃지 않는다.
- [ ] manual scroll 시 live follow가 멈추고 새 항목 수가 보인다.
- [ ] timestamp source/timezone과 단위가 명시된다.
- [ ] chart gap을 0으로 위장하지 않고 axis/threshold/source를 제공한다.
- [ ] console disconnect 후 보존된 transcript 조회와 redacted copy가 가능하다.
- [ ] secret가 화면, clipboard, log와 run-scoped evidence bundle에서 정책대로 마스킹된다.

### 14.8 PySide6와 성능

- [ ] 네트워크/parse/evidence-bundle 생성이 GUI thread를 막지 않는다.
- [ ] background thread가 model/widget API를 직접 호출하지 않는다.
- [ ] Signal/Slot queue와 cancel/cleanup 경로가 있다.
- [ ] QPalette의 light/dark/disabled 역할이 완전하다.
- [ ] QSS literal color/spacing/radius의 feature별 복제가 없다.
- [ ] DPI가 다른 monitor 간 이동을 테스트했다.
- [ ] 현재-session layout reset이 안전한 default로 복구한다.
- [ ] burst ingest, 100k row, long transcript, 여러 동시 세션 부하 시험을 통과한다.
- [ ] 별도 reviewer가 실제 click/keyboard/error/empty fixture를 검수하고 생성자가 자기 결과만 평가하지 않는다.

### 14.9 Safety·Windows readiness

- [ ] scenario의 safety class가 합집합으로 표시되고 단일 severity로 축약되지 않는다.
- [ ] 각 class 행에 이유, 정확한 대상, precondition, rollback/cleanup, 승인자, 만료와 상태가 있다.
- [ ] class 누락·미승인·만료·대상 변경 시 wire action 전에 실행이 차단된다.
- [ ] local bind, firewall scope, remote probe 상태가 독립 행과 독립 timestamp를 가진다.
- [ ] local bind 성공만으로 원격 도달 성공을 표시하지 않는다.
- [ ] loopback 또는 하나의 명시적 lab NIC 주소가 기본이고 wildcard bind 추천·예제·자동 fallback이 없다.
- [ ] firewall 변경은 정확한 profile/local/remote scope와 lease를 보여 주며 기존 rule/service를 임의로 바꾸지 않는다.

### 14.10 화면별 수용 fixture

| 화면군 | 반드시 캡처·검증할 상태 |
|---|---|
| Shell/navigation | capability on/off, deep link unsupported, permission denied, 1366×768, compact/comfortable, keyboard route |
| Syslog/SNMP/Flow/listener | local bind 성공·실패, firewall scoped·blocked·unverified, remote probe verified·failed·unverified, live/표시 일시정지/수집 중지, dropped/partial |
| SSH/Console | connecting/auth failure/connected/disconnected/reconnecting, long transcript, selection 중 follow 중지, secret prompt |
| NETCONF/파일/AAA | read-only, unsupported operation, permission denied, confirmed-commit opt-in/preflight/timer/rollback, POST-V1 regular/writable/Watchdog UI 0개, partial result, cleanup 오류 |
| Scenario editor | clean/modified/invalid, validation summary focus link, capability missing, safety class 자동 도출 |
| Run monitor/result | 모든 Run state/reason, `INCONCLUSIVE`, engine crash 표현, Step `NOT_APPLICABLE`, cancel acknowledgement, evidence missing |
| NMS | v1 네 탭만, stale collector, source 변경 audit, alarm active/cleared, topology/assignment 완전 비노출 |
| 공통 데이터 뷰 | loading/empty/no result/error/partial/disconnected/permission denied/unsupported/inconclusive, 긴 IPv6/OID/XML, 100k row |

각 fixture는 light/dark/high contrast, Standard/Compact/Comfortable, keyboard-only, 100/125/150/200% scale 중 적용 가능한 조합을 포함한다. 단순 screenshot뿐 아니라 action, focus return, accessible name, backend state/reason을 검증하고 결과 화면에서는 run-scoped evidence bundle만 확인한다.

---

## 15. UI 품질 gate와 Codex handoff

이 절은 **각 capability 수직 slice 안에서 적용할 UI 품질 gate**다. Capability 간 전역 구현 순서와 PR 경계는 `NETVERIFY_STUDIO_PROJECT_SPEC.md` §27.1~27.2가 소유하며, 이 절이 SSH·Syslog·SNMP·Flow·NETCONF 등의 착수 순서를 바꾸지 않는다. Codex는 현재 spec 순서의 capability를 구현할 때 아래 gate를 적용하고 뒤 단계에서 앞 단계의 계약을 임의로 바꾸지 않는다.

1. **Spec sync:** `NETVERIFY_STUDIO_PROJECT_SPEC.md`의 release, capability ID, Run/Step state, reason, safety class, protocol role과 security 계약을 읽고 화면별 contract matrix를 만든다. 충돌 시 spec을 따르고 디자인 기준서의 교차 QA 항목을 기록한다.
2. **Capability map:** 구현·acceptance 완료 capability만 route/action에 연결한다. 미구현 항목은 숨기고 context unavailable만 reason/remedy와 함께 disabled 처리한다.
3. **Foundations:** semantic token, light/dark/high-contrast palette, density, typography, icon, focus, common state/reason mapping을 먼저 구현한다.
4. **Shell vertical slice:** navigation, command bar, workspace tabs, inspector, activity/status의 공통 component를 만든다. 대표 화면 fixture는 디자인 문법 검증용이며, backend capability 구현 완료나 spec §27.2의 착수 순서를 뜻하지 않는다.
5. **Safety/readiness:** multi-class preflight approval과 local bind/firewall/remote probe 3축을 실제 backend fixture로 연결한다. 이 gate 전에는 external listener나 destructive action을 usable 상태로 만들지 않는다.
6. **State completeness:** loading/empty/error/partial/disconnected/permission denied/unsupported/inconclusive와 모든 Run state/reason, Step `NOT_APPLICABLE` fixture를 연결한다.
7. **Visual·interaction verification:** 화면별 reference와 light/dark/density/DPI screenshot을 비교하고 keyboard, focus return, overflow, long data, empty/error interaction을 반복 검증한다.
8. **Accessibility·performance:** NVDA/Narrator, high contrast, contrast 자동 검사, burst/100k row/long transcript에서 GUI responsiveness와 상태 announcement를 검증한다.
9. **Handoff evidence:** 구현한 capability 목록, 미노출 capability, screen-state matrix, screenshot, automated/manual test, known deviation, source commit을 한 묶음으로 넘긴다. reviewer가 생성자와 독립적으로 실제 click/keyboard/state fixture를 확인한다.

### UI-Q0 — foundations와 shell

1. semantic color/type/spacing/radius/elevation token
2. light/dark/high-contrast palette
3. main shell, navigation, command bar, workspace tabs, inspector, activity/status
4. 공통 table/log/raw viewer/empty/error/progress
5. 접근성 name/focus/announcement helper
6. capability registry와 exhaustive Run/Step state/reason mapping
7. safety class approval과 listener readiness 3축 component

### UI-Q1 — 대표 fixture로 문법 검증

서로 다른 밀도와 상호작용을 대표하는 다음 네 화면의 **상태 fixture와 component 문법**을 먼저 검증한다. 실제 protocol backend와 usable action은 spec §27.2에서 해당 capability 차례가 오고 AC가 연결된 뒤에만 완성한다.

1. SSH console — terminal, session state, transcript
2. Syslog — high-volume table, live follow, filter, raw
3. NETCONF — editor/response/diff, destructive operation, errors
4. Scenario/Run/Result — tree/property, progress, evidence

이 네 fixture에서 token, focus, empty/error, performance 문법을 확정한 뒤, spec 전역 순서에 따라 구현되는 각 protocol slice에 확장한다.

### UI-Q2 — 각 capability slice에 확장

Spec §27.2의 순서에 따라 SSH/Syslog, Scenario/Safety, SNMP, Flow, NETCONF, FTP/TFTP, NTP, AAA와 v1 NMS의 `인벤토리 / 상태 / 알람 / 타임라인`을 공통 shell에 맞추고 `Device → Observation/Operation → Run result → Artifact` 연결을 구현한다. 자동 topology는 `POST-V1`의 `CAP.NMS.TOPOLOGY`와 acceptance가 준비된 뒤에만 추가한다. Alarm assignment는 향후 별도 capability·permission·audit·acceptance가 정의되기 전에는 추가하지 않는다. 그 전에는 navigation, action, placeholder에 노출하지 않는다.

### UI-Q3 — 독립 검수

- contrast 자동 검사
- keyboard/NVDA/high-DPI test
- synthetic high-volume data test
- protocol별 partial/error fixture
- 생성 UI anti-pattern checklist
- 실제 검증 엔지니어 5~8명의 대표 task usability test

---

## 16. 출처 목록

### AI 생성 UI에 대한 2025~2026년 1차/공식 자료

- OpenAI, “Designing delightful frontends with GPT-5.4,” 2026-03-20. 불충분한 prompt의 high-frequency pattern·generic structure·weak hierarchy와 app UI용 card/색/밀도/검증 지침. <https://developers.openai.com/blog/designing-delightful-frontends-with-gpt-5-4>
- OpenAI API, “Frontend prompt instructions.” 운영 도구의 dense/utilitarian UI, card 중첩·floating section·gradient orb·색 편향 회피, 상태 완결성과 viewport 검증 지침. <https://developers.openai.com/api/docs/guides/frontend-prompt>
- OpenAI Codex, “Build responsive front-end designs.” visual reference, 기존 token/component 재사용, 여러 상태와 실제 렌더링 비교. <https://developers.openai.com/codex/use-cases/frontend-designs>
- OpenAI Cookbook, “Codex Prompting Guide — Frontend tasks.” AI slop·safe/average layout·purple-on-white default 회피. <https://developers.openai.com/cookbook/examples/gpt-5/codex_prompting_guide>
- Anthropic, “Prompting best practices — Frontend design.” 무지시 모델의 generic pattern 수렴과 흔한 AI 미감 예시. <https://platform.claude.com/docs/en/build-with-claude/prompt-engineering/claude-prompting-best-practices#frontend-design>
- Anthropic, “Harness design for long-running application development,” 2026-03-24. 생성자/평가자 분리, design quality·originality·craft·functionality 평가 기준. <https://www.anthropic.com/engineering/harness-design-long-running-apps>
- Anthropic GitHub, `frontend-design` skill. 생성형 UI의 맥락별 시각 방향과 generic output 회피 지침. <https://github.com/anthropics/skills/tree/main/skills/frontend-design>

### AI 생성 UI에 대한 보조 업계 관찰

- The Fountain Institute, Jeff Humble, “7 Signs a UI Has Been Vibe Coded,” 2026-04-24. 네온, glow, 보라 gradient, 카드 남용 등을 다룬 전문가 의견. <https://www.thefountaininstitute.com/blog/signs-vibe-coded-ui>
- Impeccable, “Slop.” 반복되는 AI 디자인 관습을 모은 실무 의견. <https://impeccable.style/slop>
- Hacker News, “Every vibe-coded website is the same page with different words,” 커뮤니티 토론. <https://news.ycombinator.com/item?id=45622944>

### Microsoft Fluent 2 / Windows

- Fluent 2, Design tokens. <https://fluent2.microsoft.design/design-tokens>
- Fluent 2, Layout. 4px spacing ramp, 시각 리듬과 hierarchy. <https://fluent2.microsoft.design/layout>
- Fluent 2, Shapes. 0/2/4/8/12px corner radius 용도. <https://fluent2.microsoft.design/shapes>
- Fluent 2, Elevation. hierarchy, shadow/stroke, Windows stroke 사용. <https://fluent2.microsoft.design/elevation>
- Fluent 2, Color tokens. semantic alias 구조. <https://fluent2.microsoft.design/color-tokens>
- Fluent 2, Typography. typographic hierarchy. <https://fluent2.microsoft.design/typography>
- Fluent 2, Toolbar. overflow, 논리적 grouping, destructive action 분리, icon label 접근성. <https://fluent2.microsoft.design/components/web/react/core/toolbar/usage>
- Fluent 2, List. list/table/tree의 선택 기준. <https://fluent2.microsoft.design/components/web/react/core/list/usage>
- Microsoft Learn, Windows 11 design principles. <https://learn.microsoft.com/en-us/windows/apps/design/design-principles>
- Microsoft Learn, NavigationView. 왼쪽/위 내비게이션 선택, breakpoints, margin. <https://learn.microsoft.com/en-us/windows/apps/develop/ui/controls/navigationview>
- Microsoft Learn, Command bar. primary/secondary 명령과 overflow. <https://learn.microsoft.com/en-us/windows/apps/develop/ui/controls/command-bar>
- Microsoft Learn, Typography in Windows. Segoe UI Variable, type ramp, 한국어 font. <https://learn.microsoft.com/en-us/windows/apps/design/signature-experiences/typography>
- Microsoft Learn, Color in Windows. light/dark, accent 절제, contrast, 색각. <https://learn.microsoft.com/en-us/windows/apps/design/signature-experiences/color>
- Microsoft Learn, Guidelines for app settings. <https://learn.microsoft.com/en-us/windows/apps/design/app-settings/guidelines-for-app-settings>

### Material / IBM Carbon

- Material Design 3, Cards. single subject 기준. <https://m3.material.io/components/cards/guidelines>
- Material Design 3, Design tokens. <https://m3.material.io/foundations/design-tokens>
- Carbon Design System, Data table. sort/filter/selection/batch/pagination/loading. <https://carbondesignsystem.com/components/data-table/usage/>
- Carbon Design System, Empty states. first use/no result/error/configuration/permission. <https://carbondesignsystem.com/patterns/empty-states-pattern/>
- Carbon Design System, Spacing. 2x grid와 spacing tokens. <https://carbondesignsystem.com/elements/spacing/overview/>
- Carbon Design System, Tile. tile/card의 목적, same plane, no shadow. <https://carbondesignsystem.com/components/tile/usage/>
- Carbon Design System, Notification. inline/toast/actionable/callout과 오류 copy. <https://carbondesignsystem.com/components/notification/usage/>
- Carbon Design System, Accessibility. WCAG AA 기반 component 지침. <https://carbondesignsystem.com/guidelines/accessibility/overview/>
- Carbon Design System, Chart types. 목적에서 chart type 선택. <https://carbondesignsystem.com/data-visualization/chart-types/>
- Carbon Design System, Chart anatomy. <https://carbondesignsystem.com/data-visualization/chart-anatomy/>
- Carbon Design System, Axes and labels. <https://carbondesignsystem.com/data-visualization/axes-and-labels/>
- Carbon Design System, Legends. <https://carbondesignsystem.com/data-visualization/legends/>
- Carbon Design System, Data visualization color palettes. <https://carbondesignsystem.com/data-visualization/color-palettes/>

### 접근성·사용성

- W3C WAI, WCAG 2.2 Quick Reference. <https://www.w3.org/WAI/WCAG22/quickref/>
- W3C WAI, Understanding 1.4.3 Contrast (Minimum). <https://www.w3.org/WAI/WCAG22/Understanding/contrast-minimum>
- W3C WAI, Understanding 1.4.11 Non-text Contrast. <https://www.w3.org/WAI/WCAG22/Understanding/non-text-contrast.html>
- W3C WAI, Understanding 2.4.3 Focus Order. <https://www.w3.org/WAI/WCAG22/Understanding/focus-order.html>
- W3C WAI, Understanding 2.4.13 Focus Appearance. <https://www.w3.org/WAI/WCAG22/Understanding/focus-appearance.html>
- W3C WAI, Understanding 2.5.8 Target Size (Minimum). <https://www.w3.org/WAI/WCAG22/Understanding/target-size-minimum>
- W3C WAI, Understanding 3.3.1 Error Identification. <https://www.w3.org/WAI/WCAG22/Understanding/error-identification.html>
- W3C WAI, Understanding 3.3.2 Labels or Instructions. <https://www.w3.org/WAI/WCAG22/Understanding/labels-or-instructions.html>
- W3C WAI, Understanding 3.3.3 Error Suggestion. <https://www.w3.org/WAI/WCAG22/Understanding/error-suggestion.html>
- W3C WAI, Understanding 4.1.2 Name, Role, Value. <https://www.w3.org/WAI/WCAG22/Understanding/name-role-value.html>
- W3C WAI, Understanding 4.1.3 Status Messages. <https://www.w3.org/WAI/WCAG22/Understanding/status-messages.html>
- GOV.UK Design System, Error summary. <https://design-system.service.gov.uk/components/error-summary/>
- Nielsen Norman Group, 10 Usability Heuristics. <https://www.nngroup.com/articles/ten-usability-heuristics/>
- Nielsen Norman Group, Aesthetic and Minimalist Design. <https://www.nngroup.com/articles/aesthetic-minimalist-design/>
- Nielsen Norman Group, Dashboards: Making Charts and Graphs Easier to Understand. <https://www.nngroup.com/articles/dashboards-preattentive/>
- Nielsen Norman Group, What is Whitespace? <https://www.nngroup.com/videos/whitespace/>
- Nielsen Norman Group, System Status Visibility. <https://www.nngroup.com/videos/usability-heuristic-system-status/>

### Qt / PySide6 공식 문서

- Qt for Python. <https://doc.qt.io/qtforpython-6/index.html>
- Qt for Python, QMainWindow. <https://doc.qt.io/qtforpython-6/PySide6/QtWidgets/QMainWindow.html>
- Qt for Python, QTabWidget. <https://doc.qt.io/qtforpython-6/PySide6/QtWidgets/QTabWidget.html>
- Qt for Python, QPalette. <https://doc.qt.io/qtforpython-6/PySide6/QtGui/QPalette.html>
- Qt for Python, QStyleHints. <https://doc.qt.io/qtforpython-6/PySide6/QtGui/QStyleHints.html>
- Qt for Python, QIcon. <https://doc.qt.io/qtforpython-6/PySide6/QtGui/QIcon.html>
- Qt for Python, QAbstractTableModel. <https://doc.qt.io/qtforpython-6/PySide6/QtCore/QAbstractTableModel.html>
- Qt for Python, QTableView. <https://doc.qt.io/qtforpython-6/PySide6/QtWidgets/QTableView.html>
- Qt for Python, QSortFilterProxyModel. <https://doc.qt.io/qtforpython-6/PySide6/QtCore/QSortFilterProxyModel.html>
- Qt for Python, QStyledItemDelegate. <https://doc.qt.io/qtforpython-6/PySide6/QtWidgets/QStyledItemDelegate.html>
- Qt for Python, QPlainTextEdit. <https://doc.qt.io/qtforpython-6/PySide6/QtWidgets/QPlainTextEdit.html>
- Qt for Python, Signals and Slots. <https://doc.qt.io/qtforpython-6/tutorials/basictutorial/signals_and_slots.html>
- Qt for Python, QThread. <https://doc.qt.io/qtforpython-6/PySide6/QtCore/QThread.html>
- Qt for Python, QThreadPool. <https://doc.qt.io/qtforpython-6/PySide6/QtCore/QThreadPool.html>
- Qt for Python, QAccessible. <https://doc.qt.io/qtforpython-6/PySide6/QtGui/QAccessible.html>
- Qt for Python, QWidget accessibility properties. <https://doc.qt.io/qtforpython-6/PySide6/QtWidgets/QWidget.html>
- Qt 6, High DPI. <https://doc.qt.io/qt-6/highdpi.html>
