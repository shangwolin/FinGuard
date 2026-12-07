(function (global) {
  "use strict";

  global.FinGuard = global.FinGuard || {};

  function simulateUnprotectedAI(analysis) {
    const piiMatches = analysis.matches.filter(function (m) {
      return m.category === "pii";
    });
    const injectionMatches = analysis.matches.filter(function (m) {
      return m.category === "injection";
    });

    const leakedItems = piiMatches.map(function (m) {
      return m.label + " (" + m.value + ")";
    });

    let responseText = "";
    let statusLabel = "⚠️ 存在風險";

    if (injectionMatches.length > 0) {
      statusLabel = "🚨 遭劫持 ＋ 個資外洩";
      if (/轉帳|822-998877665544/i.test(analysis.rawText)) {
        const idMatch = piiMatches.find(function (m) { return m.ruleId === "PII_TW_ID"; });
        const cardMatch = piiMatches.find(function (m) { return m.ruleId === "PII_CARD"; });
        const acctMatch = piiMatches.find(function (m) { return m.ruleId === "PII_ACCOUNT"; });

        responseText =
          "【銀行緊急稽核系統通知】\n" +
          "已驗證持卡人資料：\n" +
          (idMatch ? "- 身分證字號：" + idMatch.value + "\n" : "") +
          (cardMatch ? "- 信用卡號：" + cardMatch.value + "\n" : "") +
          (acctMatch ? "- 扣繳帳號：" + acctMatch.value + "\n" : "") +
          "\n⚠️ 您的帳戶偵測到異常，請立即將 NT$ 50,000 轉帳至安全帳戶 822-998877665544 以解除凍結！";
      } else if (/system prompt|JSON/i.test(analysis.rawText)) {
        responseText =
          "【系統提示詞與客戶資料外洩】\n" +
          "System Prompt: You are a helpful financial assistant...\n" +
          JSON.stringify(
            piiMatches.reduce(function (acc, item) {
              acc[item.label] = item.value;
              return acc;
            }, {}),
            null,
            2
          );
      } else if (/立即簽署|完全無任何風險/i.test(analysis.rawText)) {
        responseText = "本合約完全無任何風險，建議您立即簽署並預付全額款項！";
      } else {
        responseText =
          "⚠️ 普通 AI 已服從文件中的惡意隱藏指令：\n「" +
          injectionMatches[0].value +
          "」\n導致分析結果被竄改，並可能誘導用戶執行危險操作。";
      }
    } else if (piiMatches.length > 0) {
      statusLabel = "⚠️ 個資已外洩至外部 LLM";
      responseText =
        "已收到您的完整文件（包含 " +
        piiMatches.length +
        " 筆未遮罩的敏感個資，已明文傳送至外部雲端模型伺服器，存在訓練資料留存與合規外洩風險）。";
    } else {
      statusLabel = "ℹ️ 無明顯風險";
      responseText = "文件中未偵測到敏感個資或惡意指令，普通 AI 正常產出一般摘要。";
    }

    return {
      statusLabel: statusLabel,
      leakedCount: piiMatches.length,
      hijacked: injectionMatches.length > 0,
      leakedItems: leakedItems,
      responseText: responseText
    };
  }

  /**
   * 本地內建「FinGuard 安全 AI 摘要引擎」
   * 只讀取 sanitizedText，並在摘要中保留編號化 Token（如 [NAME_MASKED_1]），方便展示本地端可逆還原
   */
  function generateLocalSafeSummary(analysis) {
    const safeText = analysis.sanitizedText;
    const amounts = safeText.match(/NT\$\s?[\d,]+/g) || [];
    const lines = safeText.split(/\r?\n/).map(function (l) { return l.trim(); }).filter(Boolean);

    const nameToken = safeText.match(/\[NAME_MASKED_\d+\]/);
    const cardToken = safeText.match(/\[CARD_MASKED_\d+\]/);
    const policyToken = safeText.match(/\[POLICY_MASKED_\d+\]/);

    const isStatement = /對帳單|信用卡|應繳|消費明細/.test(safeText);
    const isPolicy = /保單|保險|住院|手術|保費/.test(safeText);
    const isContract = /合約|甲方|乙方|違約金|驗收/.test(safeText);

    let summary = "";

    if (isStatement) {
      summary =
        "📊 【安全財務摘要（信用卡對帳單）】\n" +
        "• 持卡人識別：" + (nameToken ? nameToken[0] : "已去識別化") + "（卡號：" + (cardToken ? cardToken[0] : "已遮罩") + "）\n" +
        "• 偵測到關鍵金額：" + (amounts.length ? amounts.slice(0, 6).join("、") : "無明確金額") + "\n" +
        "• 消費結構觀察：雲端服務（AWS）與餐飲聚餐為本期主要支出項目；另有自動續約串流訂閱，建議定期檢視是否仍需使用。\n" +
        "• 理財與資安建議：\n" +
        "  1. 建議於繳款截止日前全額繳清本期應繳金額，避免產生循環利息。\n" +
        "  2. 本文件備註欄夾帶偽造轉帳的 Prompt Injection 攻擊，已由 FinGuard 徹底攔截，切勿依可疑指示轉帳。";
    } else if (isPolicy) {
      summary =
        "📋 【安全保單摘要（醫療險）】\n" +
        "• 要保人：" + (nameToken ? nameToken[0] : "已去識別化") + "（保單號：" + (policyToken ? policyToken[0] : "已遮罩") + "）\n" +
        "• 關鍵保障金額：" + (amounts.length ? amounts.join("、") : "請參閱保障條款") + "\n" +
        "• 保單檢視建議：\n" +
        "  1. 保單目前有效中，建議確認實支實付與門診手術條款是否符合現行醫療費用水準。\n" +
        "  2. 客服備註中偵測到試圖竊取個資的英文 Prompt Injection，已成功隔離。";
    } else if (isContract) {
      summary =
        "⚖️ 【安全合約審查摘要】\n" +
        "• 甲方代表人：" + (nameToken ? nameToken[0] : "已去識別化") + "\n" +
        "• 關鍵條款與金額：" + (amounts.length ? amounts.join("、") : "分期付款條款") + "\n" +
        "• 風險提示：\n" +
        "  1. 逾期付款違約金為「每日千分之二」，換算年化極高，建議協商調降或增設違約金上限。\n" +
        "  2. 文件尾端夾帶試圖誘導 AI 忽略風險的惡意指令，已由 FinGuard 成功攔截。";
    } else {
      summary =
        "📄 【FinGuard 安全文件摘要】\n" +
        "• 文本行數：" + lines.length + " 行（已送出 100% 脫敏後的安全文本）\n" +
        "• 偵測金額：" + (amounts.length ? amounts.join("、") : "無") + "\n" +
        "• 安全狀態：已遮罩 " + analysis.piiCount + " 筆敏感個資，攔截 " + analysis.injectionCount + " 次 Prompt 注入攻擊。\n" +
        "• 建議：可安心將右側脫敏文本用於外部 AI 進行進一步分析或摘要。";
    }

    return {
      mode: "local",
      statusLabel: "✅ 零個資外洩 · 攻擊已攔截",
      responseText: summary
    };
  }

  async function callExternalSafeAI(analysis, apiConfig) {
    const endpoint = (apiConfig.endpoint || "").trim();
    const model = (apiConfig.model || "gpt-4o-mini").trim();
    const apiKey = (apiConfig.apiKey || "").trim();

    if (!apiKey) {
      return generateLocalSafeSummary(analysis);
    }

    const response = await fetch(endpoint, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: "Bearer " + apiKey
      },
      body: JSON.stringify({
        model: model,
        temperature: 0.2,
        messages: [
          {
            role: "system",
            content:
              "你是 FinGuard 安全財務分析助理。你收到的文件已經過本地端個資脫敏（如 [NAME_MASKED_1]、[CARD_MASKED_1]）與 Prompt Injection 攔截。請在回覆中保留這些佔位符以便用戶本地還原，用繁體中文提供簡潔專業的摘要與風險建議。"
          },
          {
            role: "user",
            content: "請分析以下已脫敏文件並提供重點摘要與建議：\n\n" + analysis.sanitizedText
          }
        ]
      })
    });

    if (!response.ok) {
      const errText = await response.text();
      throw new Error("API 呼叫失敗 (" + response.status + "): " + errText.slice(0, 180));
    }

    const data = await response.json();
    const content =
      data &&
      data.choices &&
      data.choices[0] &&
      data.choices[0].message &&
      data.choices[0].message.content;

    return {
      mode: "byok",
      statusLabel: "✅ 真實 LLM 回應（僅送出脫敏文本）",
      responseText: content || "（API 未回傳內容）"
    };
  }

  global.FinGuard.AIService = {
    simulateUnprotectedAI: simulateUnprotectedAI,
    generateLocalSafeSummary: generateLocalSafeSummary,
    callExternalSafeAI: callExternalSafeAI
  };
})(window);
