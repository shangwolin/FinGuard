# Version — 歷史版本紀錄

## v1.1.0 (2026-12-08)
- **Layer 2 防繞過引擎升級**：新增 1-to-1 全形英數轉半形正規化（`normalizeFullWidth`）、Base64 混淆指令解碼掃描（`isSuspiciousBase64`）與句級啟發式意圖共現偵測（`INJECTION_HEURISTIC`）。
- **台灣金融個資擴充**：新增公司統一編號（含官方新制 mod 5 校驗碼 `isValidTaiwanTaxId`）、台灣市話號碼、出生年月日（西元／民國）偵測與對應規則開關。
- **左右對照互動升級**：新增雙欄同步捲動（Sync Scroll）與點擊稽核明細自動捲動並閃爍高亮定位。

## v1.0.0 (2026-12-07)
- **雙人工程與 UI/UX 分工拆分**：新增 `docs/team_division.md`，明確定義 Member A（核心安全與 AI 引擎）與 Member B（前端與 UI/UX 工作台）之檔案歸屬矩陣、介面契約與 Sprint 里程碑。
- **核心引擎深度升級**：
  - 台灣身分證字號真實校驗碼演算法（`isValidTaiwanId`）與信用卡 Luhn 演算法（`isValidLuhn`）防誤報。
  - 新增中文姓名（欄位上下文）、台灣地址、零寬字元混淆 Prompt Injection 偵測。
  - 新增可逆脫敏字典（Reversible Token Vault，如 `[NAME_MASKED_1]`）與 `rehydrate()` 本地安全還原機制。
  - 支援自訂敏感詞／Regex 規則（`customRules`）與單筆放行白名單（`ignoredValues`）。
- **UI/UX 工作台重構**：
  - 升級為左側固定導覽列多視圖工作台（安全閘道工作台 / 規則與 Vault 中心 / 本地稽核歷史）。
  - 新增拖曳上傳區、單筆放行按鈕、AI 回覆「🔓 本地端安全還原個資檢視」切換開關、安全 `.txt` 下載與 `localStorage` 本地稽核歷史。

## v0.1.0-mvp (2026-12-06)
- 初始化 VibeCoding 框架文件與記憶系統，建立 FinGuard 基礎 MVP。
