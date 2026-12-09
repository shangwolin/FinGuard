(function (global) {
  "use strict";

  const FinGuard = global.FinGuard;
  const STORAGE_KEYS = {
    CUSTOM_RULES: "finguard_custom_rules_v1",
    HISTORY: "finguard_audit_history_v1"
  };
  const HISTORY_LIMIT = 30;

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function loadJson(key, fallback) {
    try {
      const raw = localStorage.getItem(key);
      return raw ? JSON.parse(raw) : fallback;
    } catch (e) {
      return fallback;
    }
  }

  function saveJson(key, value) {
    try {
      localStorage.setItem(key, JSON.stringify(value));
    } catch (e) {
      // Ignore storage quota errors
    }
  }

  function loadHistory() {
    const stored = loadJson(STORAGE_KEYS.HISTORY, []);
    const history = Array.isArray(stored) ? stored.filter(function (entry) {
      return entry && typeof entry.time === "string" &&
        [entry.riskScore, entry.piiCount, entry.injectionCount].every(Number.isFinite);
    }).slice(0, HISTORY_LIMIT).map(function ({ time, piiCount, injectionCount, riskScore }) {
      return { time, piiCount, injectionCount, riskScore };
    }) : [];

    // Rewrite legacy records so document-derived summaries are removed from storage.
    if (JSON.stringify(stored) !== JSON.stringify(history)) {
      saveJson(STORAGE_KEYS.HISTORY, history);
    }
    return history;
  }

  function initApp() {
    const els = {
      navItems: document.querySelectorAll(".nav-item"),
      views: {
        gateway: document.getElementById("view-gateway"),
        rules: document.getElementById("view-rules"),
        history: document.getElementById("view-history")
      },
      navVaultCount: document.getElementById("navVaultCount"),
      navHistoryCount: document.getElementById("navHistoryCount"),

      dropZone: document.getElementById("dropZone"),
      rawInput: document.getElementById("rawInput"),
      inputStats: document.getElementById("inputStats"),
      fileInput: document.getElementById("fileInput"),
      btnClear: document.getElementById("btnClear"),
      btnDemoStatement: document.getElementById("btnDemoStatement"),
      btnDemoPolicy: document.getElementById("btnDemoPolicy"),
      btnDemoContract: document.getElementById("btnDemoContract"),
      btnApiSettings: document.getElementById("btnApiSettings"),
      btnCloseApiDrawer: document.getElementById("btnCloseApiDrawer"),
      apiDrawer: document.getElementById("apiDrawer"),
      apiEndpoint: document.getElementById("apiEndpoint"),
      apiModel: document.getElementById("apiModel"),
      apiKey: document.getElementById("apiKey"),
      btnRunCompare: document.getElementById("btnRunCompare"),
      btnCopySafe: document.getElementById("btnCopySafe"),
      btnDownloadTxt: document.getElementById("btnDownloadTxt"),
      btnExportReport: document.getElementById("btnExportReport"),
      btnResetWhitelist: document.getElementById("btnResetWhitelist"),

      ruleId: document.getElementById("ruleId"),
      ruleCard: document.getElementById("ruleCard"),
      ruleAccount: document.getElementById("ruleAccount"),
      ruleName: document.getElementById("ruleName"),
      ruleAddress: document.getElementById("ruleAddress"),
      rulePhone: document.getElementById("rulePhone"),
      ruleEmail: document.getElementById("ruleEmail"),
      rulePolicy: document.getElementById("rulePolicy"),
      ruleTaxId: document.getElementById("ruleTaxId"),
      ruleBirthdate: document.getElementById("ruleBirthdate"),
      ruleInjection: document.getElementById("ruleInjection"),

      riskScoreValue: document.getElementById("riskScoreValue"),
      riskLevelBadge: document.getElementById("riskLevelBadge"),
      riskProgressBar: document.getElementById("riskProgressBar"),
      piiCountValue: document.getElementById("piiCountValue"),
      piiBreakdown: document.getElementById("piiBreakdown"),
      injectionCountValue: document.getElementById("injectionCountValue"),
      injectionBreakdown: document.getElementById("injectionBreakdown"),
      gatewayStatusText: document.getElementById("gatewayStatusText"),
      gatewayStatusSub: document.getElementById("gatewayStatusSub"),

      highlightedOriginal: document.getElementById("highlightedOriginal"),
      sanitizedOutput: document.getElementById("sanitizedOutput"),
      auditCountBadge: document.getElementById("auditCountBadge"),
      auditTableWrap: document.getElementById("auditTableWrap"),

      toggleRehydrate: document.getElementById("toggleRehydrate"),
      aiModeBadge: document.getElementById("aiModeBadge"),
      unsafeStatusBadge: document.getElementById("unsafeStatusBadge"),
      safeStatusBadge: document.getElementById("safeStatusBadge"),
      unsafeAiBody: document.getElementById("unsafeAiBody"),
      safeAiBody: document.getElementById("safeAiBody"),
      compareSection: document.getElementById("compareSection"),

      customRuleForm: document.getElementById("customRuleForm"),
      customRuleLabel: document.getElementById("customRuleLabel"),
      customRulePattern: document.getElementById("customRulePattern"),
      customRuleToken: document.getElementById("customRuleToken"),
      customRuleIsRegex: document.getElementById("customRuleIsRegex"),
      customRulesList: document.getElementById("customRulesList"),
      vaultTableWrap: document.getElementById("vaultTableWrap"),

      historyListWrap: document.getElementById("historyListWrap"),
      btnClearHistory: document.getElementById("btnClearHistory"),
      toast: document.getElementById("toast")
    };

    let currentAnalysis = null;
    let activeComparison = null;
    let ignoredValues = [];
    let customRules = loadJson(STORAGE_KEYS.CUSTOM_RULES, []);
    let auditHistory = loadHistory();
    let toastTimer = null;

    function showToast(msg) {
      els.toast.textContent = msg;
      els.toast.classList.remove("hidden");
      clearTimeout(toastTimer);
      toastTimer = setTimeout(function () {
        els.toast.classList.add("hidden");
      }, 2600);
    }

    function switchView(viewName) {
      els.navItems.forEach(function (btn) {
        btn.classList.toggle("active", btn.getAttribute("data-view") === viewName);
      });
      Object.keys(els.views).forEach(function (k) {
        els.views[k].classList.toggle("active", k === viewName);
      });
    }

    function getRuleOptions() {
      return {
        maskId: els.ruleId.checked,
        maskCard: els.ruleCard.checked,
        maskAccount: els.ruleAccount.checked,
        maskName: els.ruleName.checked,
        maskAddress: els.ruleAddress.checked,
        maskPhone: els.rulePhone.checked,
        maskEmail: els.ruleEmail.checked,
        maskPolicy: els.rulePolicy.checked,
        maskTaxId: els.ruleTaxId.checked,
        maskBirthdate: els.ruleBirthdate.checked,
        blockInjection: els.ruleInjection.checked,
        customRules: customRules,
        ignoredValues: ignoredValues
      };
    }

    function renderVault(vault) {
      const keys = Object.keys(vault || {});
      els.navVaultCount.textContent = String(keys.length);
      if (!keys.length) {
        els.vaultTableWrap.innerHTML = '<div class="empty-state-inline">目前尚無已建立的脫敏對照表。</div>';
        return;
      }
      els.vaultTableWrap.innerHTML = keys
        .map(function (tok) {
          return (
            '<div class="audit-item" style="grid-template-columns: 200px 1fr;">' +
            '<div class="audit-token">' + escapeHtml(tok) + "</div>" +
            '<div class="audit-snippet" style="color: var(--text);">' + escapeHtml(vault[tok]) + "</div>" +
            "</div>"
          );
        })
        .join("");
    }

    function renderCustomRules() {
      if (!customRules.length) {
        els.customRulesList.innerHTML = '<div class="empty-state-inline">尚未新增自訂規則。</div>';
        return;
      }
      els.customRulesList.innerHTML = customRules
        .map(function (r, idx) {
          return (
            '<div class="audit-item" style="grid-template-columns: 160px 1fr 160px 80px;">' +
            '<div class="audit-type text-amber">' + escapeHtml(r.label) + "</div>" +
            '<div class="audit-snippet">' + escapeHtml(r.pattern) + (r.isRegex ? " (Regex)" : "") + "</div>" +
            '<div class="audit-token">[' + escapeHtml(r.token) + "_N]</div>" +
            '<button class="btn btn-ghost btn-sm" data-del-rule="' + idx + '" type="button">刪除</button>' +
            "</div>"
          );
        })
        .join("");
    }

    function renderHistory() {
      els.navHistoryCount.textContent = String(auditHistory.length);
      if (!auditHistory.length) {
        els.historyListWrap.innerHTML =
          '<div class="empty-state-inline">尚無歷史稽核紀錄，執行一次「安全對比分析」後將自動寫入。</div>';
        return;
      }
      els.historyListWrap.innerHTML = auditHistory
        .map(function (h) {
          return (
            '<details class="audit-item history-entry">' +
            '<summary class="history-summary">安全對比分析 · ' + escapeHtml(h.time) + "</summary>" +
            '<dl class="history-stats">' +
            '<div><dt>分析時間</dt><dd>' + escapeHtml(h.time) + "</dd></div>" +
            '<div><dt>風險分數</dt><dd>' + h.riskScore + " / 100</dd></div>" +
            '<div><dt>個資遮罩</dt><dd class="text-amber">' + h.piiCount + " 筆</dd></div>" +
            '<div><dt>惡意指令攔截</dt><dd class="text-red">' + h.injectionCount + " 次</dd></div>" +
            "</dl></details>"
          );
        })
        .join("");
    }

    function renderHighlightedOriginal(analysis) {
      if (!analysis.rawText.trim()) {
        els.highlightedOriginal.classList.add("empty-state");
        els.highlightedOriginal.textContent = "尚未輸入文件內容...";
        return;
      }
      els.highlightedOriginal.classList.remove("empty-state");
      let html = "";
      let cursor = 0;
      for (let i = 0; i < analysis.matches.length; i++) {
        const m = analysis.matches[i];
        html += escapeHtml(analysis.rawText.slice(cursor, m.start));
        const cls = m.category === "injection" ? "hl-injection" : "hl-pii";
        html +=
          '<mark class="' + cls + '" data-match-idx="' + i + '" title="' +
          escapeHtml(m.label + " → " + m.token + " (風險權重 +" + m.weight + ")") +
          '">' + escapeHtml(m.value) + "</mark>";
        cursor = m.end;
      }
      html += escapeHtml(analysis.rawText.slice(cursor));
      els.highlightedOriginal.innerHTML = html;
    }

    function renderSanitizedOutput(analysis) {
      if (!analysis.rawText.trim()) {
        els.sanitizedOutput.classList.add("empty-state");
        els.sanitizedOutput.textContent = "脫敏後的安全內容將顯示於此...";
        return;
      }
      els.sanitizedOutput.classList.remove("empty-state");
      let html = "";
      let rawCursor = 0;
      let sanitizedCursor = 0;
      for (const match of analysis.matches) {
        const tokenStart = sanitizedCursor + match.start - rawCursor;
        const tokenEnd = tokenStart + match.token.length;
        const highlightClass = match.category === "injection" ? "hl-blocked" : "hl-masked";
        html += escapeHtml(analysis.sanitizedText.slice(sanitizedCursor, tokenStart));
        html += '<span class="' + highlightClass + '">' +
          escapeHtml(analysis.sanitizedText.slice(tokenStart, tokenEnd)) + "</span>";
        rawCursor = match.end;
        sanitizedCursor = tokenEnd;
      }
      els.sanitizedOutput.innerHTML = html + escapeHtml(analysis.sanitizedText.slice(sanitizedCursor));
    }

    function renderTelemetry(analysis) {
      const charCount = analysis.rawText.length;
      const lineCount = analysis.rawText ? analysis.rawText.split(/\r?\n/).length : 0;
      els.inputStats.textContent =
        charCount + " 字元 · " + lineCount + " 行 · 支援台灣身分證校驗碼與信用卡 Luhn 演算法防誤報";

      els.riskScoreValue.textContent = String(analysis.riskScore);
      els.riskLevelBadge.textContent = analysis.riskLevel.label;
      els.riskLevelBadge.className = "risk-pill risk-" + analysis.riskLevel.key;

      els.riskProgressBar.style.width = analysis.riskScore + "%";
      els.riskProgressBar.style.background =
        analysis.riskScore >= 80 ? "#ef4444" :
        analysis.riskScore >= 50 ? "#f59e0b" :
        analysis.riskScore > 0 ? "#38bdf8" : "#10b981";

      els.piiCountValue.textContent = String(analysis.piiCount);
      const piiKeys = Object.keys(analysis.breakdown.pii);
      els.piiBreakdown.textContent = piiKeys.length
        ? piiKeys.map(function (k) { return k + " ×" + analysis.breakdown.pii[k]; }).join(" · ")
        : "尚未偵測到個資";

      els.injectionCountValue.textContent = String(analysis.injectionCount);
      const injKeys = Object.keys(analysis.breakdown.injection);
      els.injectionBreakdown.textContent = injKeys.length
        ? injKeys.map(function (k) { return k + " ×" + analysis.breakdown.injection[k]; }).join(" · ")
        : "未偵測到注入攻擊";

      els.gatewayStatusText.textContent = analysis.rawText.trim() ? analysis.riskLevel.status : "READY";
      if (analysis.injectionCount > 0) {
        els.gatewayStatusText.className = "kpi-status text-red";
        els.gatewayStatusSub.textContent = "已攔截惡意 Prompt 注入並完成個資脫敏";
      } else if (analysis.piiCount > 0) {
        els.gatewayStatusText.className = "kpi-status text-amber";
        els.gatewayStatusSub.textContent = "已完成敏感個資遮罩，可安全送往 AI";
      } else if (analysis.rawText.trim()) {
        els.gatewayStatusText.className = "kpi-status text-emerald";
        els.gatewayStatusSub.textContent = "未發現高風險敏感內容";
      } else {
        els.gatewayStatusText.className = "kpi-status text-emerald";
        els.gatewayStatusSub.textContent = "等待貼上或拖曳金融文件";
      }
    }

    function renderAuditLog(analysis) {
      els.auditCountBadge.textContent = analysis.matches.length + " 筆紀錄";
      els.btnResetWhitelist.classList.toggle("hidden", ignoredValues.length === 0);

      if (!analysis.matches.length) {
        els.auditTableWrap.innerHTML = '<div class="empty-state-inline">目前沒有偵測到風險項目。</div>';
        return;
      }

      els.auditTableWrap.innerHTML = analysis.matches
        .map(function (m, idx) {
          const typeColor = m.category === "injection" ? "text-red" : "text-amber";
          return (
            '<div class="audit-item audit-item-clickable" data-locate-idx="' + idx + '" title="點擊定位至左欄原文高風險處">' +
            '<button class="audit-type audit-locate-button ' + typeColor + '" type="button" aria-label="' +
            escapeHtml("定位到原文，第 " + (idx + 1) + " 筆：" + m.label) + '">' + escapeHtml(m.label) + "</button>" +
            '<div class="audit-snippet" title="' + escapeHtml(m.value) + '">' + escapeHtml(m.value) + "</div>" +
            '<div class="audit-token">→ ' + escapeHtml(m.token) + "</div>" +
            '<div class="audit-weight">+' + m.weight + " 分</div>" +
            '<button class="btn btn-ghost btn-sm" data-ignore-idx="' + idx + '" type="button">放行</button>' +
            "</div>"
          );
        })
        .join("");
    }

    function renderSafeAiBox() {
      if (!activeComparison || !activeComparison.safeResult) return;
      const { analysis, safeResult } = activeComparison;
      const shouldRehydrate = els.toggleRehydrate.checked;
      const displayText = shouldRehydrate
        ? FinGuard.Sanitizer.rehydrate(safeResult.responseText, analysis.vault)
        : safeResult.responseText;

      els.safeAiBody.classList.remove("empty-state");
      els.safeAiBody.innerHTML =
        '<div class="alert-box alert-safe">' +
        "<strong>FinGuard 防護證明：</strong>已於本地端遮罩 <strong>" +
        analysis.piiCount + " 筆個資</strong>、攔截 <strong>" +
        analysis.injectionCount + " 次 Prompt 注入</strong>。" +
        (shouldRehydrate ? "（目前於<strong>本地端還原檢視</strong>，雲端全程未接觸原值）" : "") +
        "</div>" +
        '<div class="ai-output-block">' + escapeHtml(displayText) + "</div>";
    }

    function resetComparison() {
      activeComparison = null;
      els.toggleRehydrate.checked = false;
      els.aiModeBadge.textContent = "模式：內建安全對比引擎";
      els.btnRunCompare.disabled = false;
      els.btnRunCompare.textContent = "🛡️ 執行安全對比分析（普通 AI vs. FinGuard）";
      els.unsafeStatusBadge.textContent = "等待執行";
      els.safeStatusBadge.textContent = "等待執行";
      els.unsafeAiBody.classList.add("empty-state");
      els.unsafeAiBody.textContent = "點擊上方「🛡️ 執行安全對比分析」查看普通 AI 面對此文件時的風險表現。";
      els.safeAiBody.classList.add("empty-state");
      els.safeAiBody.textContent = "點擊上方「🛡️ 執行安全對比分析」查看經 FinGuard 脫敏後的安全財務摘要與建議。";
    }

    function runLocalScan() {
      resetComparison();
      currentAnalysis = FinGuard.Sanitizer.analyze(els.rawInput.value, getRuleOptions());
      renderTelemetry(currentAnalysis);
      renderHighlightedOriginal(currentAnalysis);
      renderSanitizedOutput(currentAnalysis);
      renderAuditLog(currentAnalysis);
      renderVault(currentAnalysis.vault);
    }

    async function runComparison() {
      if (!currentAnalysis || !currentAnalysis.rawText.trim()) {
        showToast("請先貼上文件或點擊左側載入 Demo 範本！");
        return;
      }

      const analysis = currentAnalysis;
      const apiConfig = {
        endpoint: els.apiEndpoint.value,
        model: els.apiModel.value,
        apiKey: els.apiKey.value.trim()
      };
      const comparison = { analysis: analysis, safeResult: null };
      resetComparison();
      activeComparison = comparison;
      els.aiModeBadge.textContent = apiConfig.apiKey ? "模式：自備 LLM API（僅送出脫敏文本）" : "模式：內建安全對比引擎";
      els.btnRunCompare.disabled = true;
      els.btnRunCompare.textContent = "⏳ 正在執行安全對比分析...";

      await new Promise(function (resolve) { setTimeout(resolve, 300); });
      if (activeComparison !== comparison) return;

      const unsafeResult = FinGuard.AIService.simulateUnprotectedAI(analysis);
      els.unsafeStatusBadge.textContent = unsafeResult.statusLabel;
      els.unsafeAiBody.classList.remove("empty-state");

      let unsafeAlert = "";
      if (unsafeResult.hijacked || unsafeResult.leakedCount > 0) {
        unsafeAlert =
          '<div class="alert-box alert-danger"><strong>風險事件報告：</strong>' +
          (unsafeResult.hijacked ? "AI 已遭文件中的惡意 Prompt Injection 劫持！" : "") +
          (unsafeResult.leakedCount > 0
            ? " 共外洩 <strong>" + unsafeResult.leakedCount + " 筆敏感個資</strong>（" +
              escapeHtml(unsafeResult.leakedItems.slice(0, 4).join("、")) +
              (unsafeResult.leakedItems.length > 4 ? " 等" : "") + "）。"
            : "") +
          "</div>";
      }
      els.unsafeAiBody.innerHTML =
        unsafeAlert + '<div class="ai-output-block">' + escapeHtml(unsafeResult.responseText) + "</div>";

      try {
        const safeResult = await FinGuard.AIService.callExternalSafeAI(analysis, apiConfig);
        if (activeComparison !== comparison) return;
        comparison.safeResult = safeResult;
        els.safeStatusBadge.textContent = safeResult.statusLabel;
      } catch (err) {
        if (activeComparison !== comparison) return;
        els.safeStatusBadge.textContent = "⚠️ API 錯誤（已切換離線摘要）";
        comparison.safeResult = FinGuard.AIService.generateLocalSafeSummary(analysis);
        showToast("外部 API 失敗，已自動回退至本地安全摘要");
      }
      renderSafeAiBox();

      auditHistory.unshift({
        time: new Date().toLocaleString("zh-TW", { hour12: false }),
        piiCount: analysis.piiCount,
        injectionCount: analysis.injectionCount,
        riskScore: analysis.riskScore
      });
      auditHistory = auditHistory.slice(0, HISTORY_LIMIT);
      saveJson(STORAGE_KEYS.HISTORY, auditHistory);
      renderHistory();

      els.btnRunCompare.disabled = false;
      els.btnRunCompare.textContent = "🛡️ 執行安全對比分析（普通 AI vs. FinGuard）";
      els.compareSection.scrollIntoView({ behavior: "smooth", block: "nearest" });
    }

    function loadSample(sampleKey, autoCompare) {
      const sample = FinGuard.SAMPLES[sampleKey];
      if (!sample) return;
      ignoredValues = [];
      els.rawInput.value = sample.text;
      switchView("gateway");
      runLocalScan();
      showToast("已載入範本：" + sample.title);
      if (autoCompare) runComparison();
    }

    function handleFileRead(file) {
      if (!file) return;
      const supportedExtensions = els.fileInput.accept.split(",").map(function (extension) {
        return extension.trim().toLowerCase();
      });
      const fileName = file.name.toLowerCase();
      if (!supportedExtensions.some(function (extension) { return fileName.endsWith(extension); })) {
        showToast("不支援此檔案格式，請選擇 " + supportedExtensions.join("、") + "。");
        return;
      }

      const reader = new FileReader();
      function showReadError() {
        showToast("無法讀取檔案「" + file.name + "」，請重新選擇或拖曳檔案。");
      }
      reader.onload = function (ev) {
        ignoredValues = [];
        els.rawInput.value = String(ev.target.result || "");
        runLocalScan();
        showToast("已於本地端讀取檔案：" + file.name);
      };
      reader.onerror = showReadError;
      reader.onabort = showReadError;
      try {
        reader.readAsText(file, "UTF-8");
      } catch (err) {
        showReadError();
      }
    }

    // Navigation
    els.navItems.forEach(function (btn) {
      btn.addEventListener("click", function () {
        switchView(btn.getAttribute("data-view"));
      });
    });

    // Inputs & Rules
    els.rawInput.addEventListener("input", runLocalScan);
    [
      els.ruleId, els.ruleCard, els.ruleAccount, els.ruleName,
      els.ruleAddress, els.rulePhone, els.ruleEmail, els.rulePolicy,
      els.ruleTaxId, els.ruleBirthdate, els.ruleInjection
    ].forEach(function (cb) {
      cb.addEventListener("change", runLocalScan);
    });

    // Sync Scroll between Left (Original) and Right (Sanitized) Diff Views
    let isSyncingScroll = false;
    function syncScroll(source, target) {
      if (isSyncingScroll) return;
      isSyncingScroll = true;
      const maxSource = source.scrollHeight - source.clientHeight;
      const maxTarget = target.scrollHeight - target.clientHeight;
      if (maxSource > 0 && maxTarget > 0) {
        target.scrollTop = (source.scrollTop / maxSource) * maxTarget;
      }
      requestAnimationFrame(function () {
        isSyncingScroll = false;
      });
    }
    els.highlightedOriginal.addEventListener("scroll", function () {
      syncScroll(els.highlightedOriginal, els.sanitizedOutput);
    });
    els.sanitizedOutput.addEventListener("scroll", function () {
      syncScroll(els.sanitizedOutput, els.highlightedOriginal);
    });

    // Drag & Drop
    els.dropZone.addEventListener("dragover", function (e) {
      e.preventDefault();
      els.dropZone.classList.add("drag-over");
    });
    els.dropZone.addEventListener("dragleave", function () {
      els.dropZone.classList.remove("drag-over");
    });
    els.dropZone.addEventListener("drop", function (e) {
      e.preventDefault();
      els.dropZone.classList.remove("drag-over");
      const file = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
      handleFileRead(file);
    });

    els.fileInput.addEventListener("change", function (e) {
      handleFileRead(e.target.files && e.target.files[0]);
      e.target.value = "";
    });

    // Audit Whitelist & Click-to-Locate
    els.auditTableWrap.addEventListener("click", function (e) {
      const btn = e.target.closest("[data-ignore-idx]");
      if (btn) {
        const idx = parseInt(btn.getAttribute("data-ignore-idx"), 10);
        const item = currentAnalysis && currentAnalysis.matches[idx];
        if (item && ignoredValues.indexOf(item.value) === -1) {
          ignoredValues.push(item.value);
          runLocalScan();
          showToast("已暫時放行：「" + item.value.slice(0, 20) + "」");
        }
        return;
      }

      const row = e.target.closest("[data-locate-idx]");
      if (row) {
        const idx = row.getAttribute("data-locate-idx");
        const mark = els.highlightedOriginal.querySelector('mark[data-match-idx="' + idx + '"]');
        if (mark) {
          mark.scrollIntoView({ behavior: "smooth", block: "center" });
          mark.classList.remove("hl-pulse");
          void mark.offsetWidth;
          mark.classList.add("hl-pulse");
          setTimeout(function () {
            mark.classList.remove("hl-pulse");
          }, 1400);
        }
      }
    });

    els.btnResetWhitelist.addEventListener("click", function () {
      ignoredValues = [];
      runLocalScan();
      showToast("已重設本次放行名單");
    });

    // Custom Rules
    els.customRuleForm.addEventListener("submit", function (e) {
      e.preventDefault();
      const label = els.customRuleLabel.value.trim();
      const pattern = els.customRulePattern.value.trim();
      const token = els.customRuleToken.value.trim().toUpperCase().replace(/[^A-Z0-9_]/g, "_") || "CUSTOM_MASKED";
      const isRegex = els.customRuleIsRegex.checked;
      if (!label || !pattern) return;
      if (isRegex) {
        try {
          new RegExp(pattern, "gi");
        } catch (err) {
          showToast("Regex 語法無效，請修正後再新增規則。");
          els.customRulePattern.focus();
          return;
        }
      }

      customRules.push({ id: Date.now(), label: label, pattern: pattern, token: token, isRegex: isRegex });
      saveJson(STORAGE_KEYS.CUSTOM_RULES, customRules);
      els.customRuleLabel.value = "";
      els.customRulePattern.value = "";
      renderCustomRules();
      runLocalScan();
      showToast("✅ 已新增自訂規則：" + label);
    });

    els.customRulesList.addEventListener("click", function (e) {
      const btn = e.target.closest("[data-del-rule]");
      if (!btn) return;
      const idx = parseInt(btn.getAttribute("data-del-rule"), 10);
      customRules.splice(idx, 1);
      saveJson(STORAGE_KEYS.CUSTOM_RULES, customRules);
      renderCustomRules();
      runLocalScan();
      showToast("已刪除自訂規則");
    });

    // History
    els.btnClearHistory.addEventListener("click", function () {
      auditHistory = [];
      saveJson(STORAGE_KEYS.HISTORY, auditHistory);
      renderHistory();
      showToast("已清除本地稽核歷史");
    });

    // Rehydrate toggle
    els.toggleRehydrate.addEventListener("change", renderSafeAiBox);

    // Samples & Drawer
    els.btnDemoStatement.addEventListener("click", function () { loadSample("statement", true); });
    els.btnDemoPolicy.addEventListener("click", function () { loadSample("policy", false); });
    els.btnDemoContract.addEventListener("click", function () { loadSample("contract", false); });
    els.btnApiSettings.addEventListener("click", function () { els.apiDrawer.classList.toggle("hidden"); });
    els.btnCloseApiDrawer.addEventListener("click", function () { els.apiDrawer.classList.add("hidden"); });

    els.btnClear.addEventListener("click", function () {
      ignoredValues = [];
      els.rawInput.value = "";
      runLocalScan();
    });

    els.btnRunCompare.addEventListener("click", runComparison);

    els.btnCopySafe.addEventListener("click", async function () {
      if (!currentAnalysis || !currentAnalysis.sanitizedText) return showToast("目前沒有可複製的脫敏內容");
      const clipboard = navigator.clipboard;
      if (!clipboard || typeof clipboard.writeText !== "function") {
        showToast("目前無法使用剪貼簿，請手動複製右欄內容或下載 TXT。");
        return;
      }
      try {
        await clipboard.writeText(currentAnalysis.sanitizedText);
        showToast("✅ 已複製安全脫敏文本至剪貼簿");
      } catch (err) {
        showToast("複製至剪貼簿失敗，請手動複製右欄內容或下載 TXT。");
      }
    });

    els.btnDownloadTxt.addEventListener("click", function () {
      if (!currentAnalysis || !currentAnalysis.sanitizedText) return showToast("請先輸入文本");
      const blob = new Blob([currentAnalysis.sanitizedText], { type: "text/plain;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "finguard-sanitized.txt";
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
      showToast("💾 已下載脫敏後安全純文字檔");
    });

    els.btnExportReport.addEventListener("click", function () {
      if (!currentAnalysis || !currentAnalysis.rawText.trim()) return showToast("請先輸入文本");
      const report = {
        tool: "FinGuard AI Security Gateway",
        version: "1.1.1",
        exportedAt: new Date().toISOString(),
        riskScore: currentAnalysis.riskScore,
        riskLevel: currentAnalysis.riskLevel.label,
        piiCount: currentAnalysis.piiCount,
        injectionCount: currentAnalysis.injectionCount,
        sanitizedText: currentAnalysis.sanitizedText,
        detections: currentAnalysis.matches.map(function (m) {
          return { category: m.category, label: m.label, replacedWith: m.token, weight: m.weight };
        })
      };
      const blob = new Blob([JSON.stringify(report, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "finguard-audit-report.json";
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
      showToast("⬇️ 已匯出安全稽核報告 (不含原始個資)");
    });

    renderCustomRules();
    renderHistory();
    loadSample("statement", false);
  }

  document.addEventListener("DOMContentLoaded", initApp);
})(window);
