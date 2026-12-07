# FinGuard — 正式部署與 Demo Day 繳交清單

## 1. 正式部署方式（3 分鐘上線，免費且非暫時環境）

由於 FinGuard 採**零建置、純前端靜態架構**，不需任何後端伺服器，以下任一方式皆可作為正式部署網址繳交：

### 方案 A：GitHub Pages（最推薦）
1. 將整個專案資料夾推送至 GitHub Repository（例如 `finguard-gateway`）。
2. 進入 Repo 的 **Settings → Pages → Build and deployment**。
3. Source 選擇 **Deploy from a branch**，Branch 選擇 `main` / `/ (root)`，點擊 **Save**。
4. 等待約 1 分鐘即可取得永久正式網址：`https://<你的帳號>.github.io/finguard-gateway/`。

### 方案 B：Netlify Drop（免 Git，拖曳即上線）
1. 前往 [app.netlify.com/drop](https://app.netlify.com/drop)。
2. 直接將整個專案資料夾（包含 `index.html`、`src/`、`tests/`）拖曳進去，立即取得永久 HTTPS 網址。

### 方案 C：本機離線版本繳交
- 直接將專案資料夾壓縮為 `FinGuard-v1.0.zip`，評審解壓縮後雙擊 `index.html` 即可於任何現代瀏覽器完整操作。

---

## 2. Demo Day 四項提交物最終檢核表

- [ ] **專案簡報（PDF，6–8 頁）**：開啟 `docs/demo_day/presentation_deck.html` → 點擊右上角「🖨️ 另存為 PDF」（記得勾選「背景圖形」），匯出為 8 頁 PDF。
- [ ] **Demo 展示影片（3–5 分鐘）**：依 `docs/demo_day/demo_video_script.md` 錄製真實操作畫面，匯出 MP4 並上傳雲端開啟檢視權限。
- [ ] **正式部署網址或本機版本**：完成上述 GitHub Pages / Netlify 部署（或附上本機壓縮檔）。
- [ ] **系統邊界說明與關鍵截圖**：依 `docs/demo_day/system_boundary_1pager.md` 補上 5 張實際截圖並匯出為 PDF / 文件提交。
