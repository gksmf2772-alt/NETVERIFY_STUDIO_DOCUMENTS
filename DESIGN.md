# NetVerify Studio Design Tokens

## 1. Atmosphere / signature

차분한 Windows 검증 워크벤치다. 화면의 80% 이상은 표, 트리, 원문 및 검사기에
사용하고 chrome은 조용하게 유지한다. Fluent 계열의 단색 neutral surface, 얇은
stroke, 하나의 청색 accent와 높은 정보 밀도가 시각적 서명이다. 장식 gradient,
glow, 중첩 card, marketing hero, 과도한 pill은 사용하지 않는다.

Layout target: 왼쪽 224px 작업 탐색, 위 48px context/command bar, 가운데 model/view
작업면, 오른쪽 320px inspector, 아래 28px activity/status bar. 첫 화면은 구현된
capability만 노출하는 표 중심의 작업 개요다.

Design read dials: variance 3/10, motion 1/10, density 8/10.

## 2. Color

| Token | Light | Dark | Semantic role |
|---|---|---|---|
| `color.canvas` | `#F3F3F3` | `#202020` | application background |
| `color.surface` | `#FFFFFF` | `#292929` | primary work surface |
| `color.surface.subtle` | `#F8F8F8` | `#242424` | command/group surface |
| `color.surface.raised` | `#FFFFFF` | `#323232` | menus and dialogs |
| `color.text.primary` | `#1B1A19` | `#F5F5F5` | body and values |
| `color.text.secondary` | `#5C5C5C` | `#C8C8C8` | supporting information |
| `color.border.subtle` | `#D1D1D1` | `#454545` | dividers |
| `color.border.strong` | `#8A8A8A` | `#797979` | control boundaries |
| `color.accent` | `#0067C0` | `#60CDFF` | selection and primary action |
| `color.accent.hover` | `#005A9E` | `#7AD7FF` | accent hover/pressed |
| `color.selection.bg` | `#E5F1FB` | `#143A4A` | selected row |
| `color.focus` | `#005A9E` | `#60CDFF` | keyboard focus ring |
| `color.error` | `#B10E1E` | `#F1707B` | error text/icon |
| `color.warning` | `#8A6D00` | `#FCE100` | warning text/icon |
| `color.inconclusive` | `#6B5D00` | `#F0D75A` | inconclusive text/icon |
| `color.success` | `#0B6A0B` | `#6CCB5F` | success text/icon |
| `color.info` | `#005A9E` | `#60CDFF` | information text/icon |

The light primary text/surface pair is approximately 17.4:1, secondary
text/surface approximately 6.7:1, and white/accent approximately 5.7:1. Status is
never communicated by color alone. Dark and high-contrast themes keep selection
and focus visually distinct. No pure black, purple gradient, glow or translucent
glass surface is permitted.

## 3. Typography

UI stack: `Malgun Gothic`, `Noto Sans KR`, `Segoe UI Variable`, `Segoe UI`, sans-serif. Raw data
stack: `Cascadia Mono`, `Consolas`, `D2Coding`, monospace.

| Token | Size / line | Weight | Role |
|---|---:|---:|---|
| `type.caption` | 12 / 16px | 400 | metadata and timestamps |
| `type.data` | 13 / 18px | 400 | tables, trees, dense fields |
| `type.body` | 14 / 20px | 400 | labels and descriptions |
| `type.body.strong` | 14 / 20px | 600 | group labels |
| `type.section` | 16 / 22px | 600 | pane headings |
| `type.subtitle` | 18 / 24px | 600 | dialog title |
| `type.page` | 20 / 28px | 600 | page title |
| `type.onboarding` | 28 / 36px | 600 | rare first-use only |

Sentence case and left alignment are mandatory. Weight 700, all-caps labels,
gradient text and general-interface monospace are prohibited.

## 4. Spacing

The base unit is 4px. Only this scale is used: `space.0=0`, `space.0.5=2`,
`space.1=4`, `space.1.5=6`, `space.2=8`, `space.3=12`, `space.4=16`,
`space.6=24`, `space.8=32`.

Standard density uses 32px table/tree rows and controls, 12px cell padding and
16px pane padding. Compact uses 28px controls/rows and 12px outer padding.
Inspector width is 320px in the shell, with a 280px minimum. Interactive targets
are at least 28px high. Splitter visual stroke is 1px with a 6px hit area.
Below 1000px the inspector is hidden; below 720px the side navigation is replaced
by the command-bar navigation selector. The minimum supported window is 390px.

## 5. Components

- Navigation: subtle surface, 32px rows, zero radius, 8px horizontal padding.
  Hover uses selection background; selected uses selection background plus a 3px
  accent edge. Focus uses the 2px focus token. Unsupported capability rows do not
  exist. Context-disabled rows include an accessible reason.
- Command bar: 48px high, subtle surface, bottom 1px divider. A pane has at most
  one filled primary action. Buttons are 32px high, 4px radius, 12px horizontal
  padding. Hover/pressed/focus/disabled states use palette roles.
- Data table: surface background, 32px rows, fixed header, alternating subtle
  surface, zero radius, 1px dividers. Loading, empty, no-result and error states
  are explicit model rows or dedicated state panels.
- Inspector: surface background, left 1px divider, 16px padding, section headings
  and dividers instead of cards. Empty copy is “행을 선택하여 세부 정보 보기”.
- Status bar: 28px high, subtle surface, top divider. State uses full text and an
  icon/shape in addition to semantic color.
- Dialog/popover: 8px radius and the only raised surfaces. Modal depth uses a
  backdrop; tooltips use the smallest elevation.

## 6. Motion

Decorative motion is disabled. Selection/focus state may transition for 80 to
120ms, panels for 160 to 200ms, and dialogs for 180 to 240ms. Only opacity and
transform may animate. Reduced-motion mode makes every transition immediate.
Live rows never slide or fade.

## 7. Depth

Depth is tonal plus border based. Main content, tables and tiles use elevation 0.
Toolbars and inspectors use a 1px stroke without shadow. Tooltip, menu and modal
may use elevation levels 4, 8 and 16 respectively. Hover shadow, neon outer glow
and mixed elevation strategies are prohibited.

## Machine-readable tokens

The Qt theme loader reads this exact JSON block. Add or change a visual value here
before consuming it in code.

<!-- NETVERIFY_TOKENS_BEGIN -->
```json
{"breakpoint":{"compact_navigation":720,"hide_inspector":1000,"minimum_window":390},"color":{"accent":{"dark":"#60CDFF","light":"#0067C0"},"accent_hover":{"dark":"#7AD7FF","light":"#005A9E"},"border_strong":{"dark":"#797979","light":"#8A8A8A"},"border_subtle":{"dark":"#454545","light":"#D1D1D1"},"canvas":{"dark":"#202020","light":"#F3F3F3"},"error":{"dark":"#F1707B","light":"#B10E1E"},"focus":{"dark":"#60CDFF","light":"#005A9E"},"inconclusive":{"dark":"#F0D75A","light":"#6B5D00"},"info":{"dark":"#60CDFF","light":"#005A9E"},"selection_bg":{"dark":"#143A4A","light":"#E5F1FB"},"success":{"dark":"#6CCB5F","light":"#0B6A0B"},"surface":{"dark":"#292929","light":"#FFFFFF"},"surface_raised":{"dark":"#323232","light":"#FFFFFF"},"surface_subtle":{"dark":"#242424","light":"#F8F8F8"},"text_primary":{"dark":"#F5F5F5","light":"#1B1A19"},"text_secondary":{"dark":"#C8C8C8","light":"#5C5C5C"},"warning":{"dark":"#FCE100","light":"#8A6D00"}},"radius":{"large":8,"medium":4,"none":0,"small":2,"xlarge":12},"size":{"command_bar":48,"control":32,"icon":16,"inspector":320,"inspector_min":280,"nav":224,"row":32,"status_bar":28},"space":{"0":0,"0_5":2,"1":4,"1_5":6,"2":8,"3":12,"4":16,"6":24,"8":32},"stroke":{"control":1,"focus":2,"subtle":1},"type":{"body":{"line":20,"size":14,"weight":400},"body_strong":{"line":20,"size":14,"weight":600},"caption":{"line":16,"size":12,"weight":400},"data":{"line":18,"size":13,"weight":400},"page":{"line":28,"size":20,"weight":600},"section":{"line":22,"size":16,"weight":600},"subtitle":{"line":24,"size":18,"weight":600}}}
```
<!-- NETVERIFY_TOKENS_END -->
