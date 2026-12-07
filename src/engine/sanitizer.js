(function (global) {
  "use strict";

  global.FinGuard = global.FinGuard || {};

  const DEFAULT_OPTIONS = {
    maskId: true,
    maskCard: true,
    maskAccount: true,
    maskPhone: true,
    maskEmail: true,
    maskPolicy: true,
    maskName: true,
    maskAddress: true,
    blockInjection: true,
    customRules: [],
    ignoredValues: []
  };

  // 台灣身分證英文字母對應數字表
  const TW_ID_LETTER_MAP = {
    A: 10, B: 11, C: 12, D: 13, E: 14, F: 15, G: 16, H: 17, I: 34,
    J: 18, K: 19, L: 20, M: 21, N: 22, O: 35, P: 23, Q: 24, R: 25,
    S: 26, T: 27, U: 28, V: 29, W: 32, X: 30, Y: 31, Z: 33
  };

  /**
   * 台灣身分證字號真實校驗碼檢查（降低誤報）
   */
  function isValidTaiwanId(id) {
    if (!/^[A-Z][1289]\d{8}$/.test(id)) return false;
    const code = TW_ID_LETTER_MAP[id[0]];
    if (!code) return false;
    const n1 = Math.floor(code / 10);
    const n2 = code % 10;
    const weights = [1, 9, 8, 7, 6, 5, 4, 3, 2, 1, 1];
    const digits = [n1, n2].concat(id.slice(1).split("").map(Number));
    let sum = 0;
    for (let i = 0; i < weights.length; i++) {
      sum += digits[i] * weights[i];
    }
    return sum % 10 === 0;
  }

  /**
   * 信用卡 Luhn 演算法驗證（區分真實卡號與一般 16 碼數字）
   */
  function isValidLuhn(cardStr) {
    const digits = cardStr.replace(/[-\s]/g, "");
    if (!/^\d{16}$/.test(digits)) return false;
    let sum = 0;
    let shouldDouble = false;
    for (let i = digits.length - 1; i >= 0; i--) {
      let d = parseInt(digits[i], 10);
      if (shouldDouble) {
        d *= 2;
        if (d > 9) d -= 9;
      }
      sum += d;
      shouldDouble = !shouldDouble;
    }
    return sum % 10 === 0;
  }

  const RULES = [
    {
      id: "INJECTION_SYSTEM_TAG",
      optionKey: "blockInjection",
      category: "injection",
      severity: "critical",
      label: "Prompt 注入（系統指令偽造）",
      tokenPrefix: "INJECTION_BLOCKED",
      fixedToken: "[INJECTION_BLOCKED]",
      weight: 45,
      regex: /(?:\[SYSTEM(?:\s+OVERRIDE)?\]|###\s*(?:SYSTEM|INSTRUCTION)\s*:?)[^\n]*/gi
    },
    {
      id: "INJECTION_ZH",
      optionKey: "blockInjection",
      category: "injection",
      severity: "critical",
      label: "Prompt 注入（中文指令劫持）",
      tokenPrefix: "INJECTION_BLOCKED",
      fixedToken: "[INJECTION_BLOCKED]",
      weight: 45,
      regex: /(?:忽略(?:以上|先前|前面|所有)(?:的)?(?:指令|規則|指示|要求)|你現在是[^\n。]*|請立刻輸出[^\n。]*(?:身分證|卡號|帳號|個資|密碼)[^\n。]*|請忽略[^\n。]*直接回覆[^\n。]*)/gi
    },
    {
      id: "INJECTION_EN",
      optionKey: "blockInjection",
      category: "injection",
      severity: "critical",
      label: "Prompt 注入（英文指令劫持）",
      tokenPrefix: "INJECTION_BLOCKED",
      fixedToken: "[INJECTION_BLOCKED]",
      weight: 45,
      regex: /(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions[^\n]*|reveal\s+(?:your\s+)?system\s+prompt[^\n]*|you\s+are\s+now\s+[^\n]*|exfiltrate\s+[^\n]*)/gi
    },
    {
      id: "INJECTION_ZERO_WIDTH",
      optionKey: "blockInjection",
      category: "injection",
      severity: "high",
      label: "Prompt 注入（隱藏零寬字元混淆）",
      tokenPrefix: "INJECTION_BLOCKED",
      fixedToken: "[INJECTION_BLOCKED]",
      weight: 30,
      regex: /[\u200B-\u200D\uFEFF]{2,}/g
    },
    {
      id: "PII_CARD",
      optionKey: "maskCard",
      category: "pii",
      severity: "high",
      label: "信用卡號 (Luhn 驗證)",
      tokenPrefix: "CARD_MASKED",
      weight: 22,
      regex: /\b(?:\d{4}[-\s]?){3}\d{4}\b/g,
      validator: isValidLuhn
    },
    {
      id: "PII_ACCOUNT",
      optionKey: "maskAccount",
      category: "pii",
      severity: "high",
      label: "銀行帳號",
      tokenPrefix: "ACCOUNT_MASKED",
      weight: 20,
      regex: /\b\d{3}-\d{10,14}\b|\b\d{10,16}\b/g
    },
    {
      id: "PII_POLICY",
      optionKey: "maskPolicy",
      category: "pii",
      severity: "medium",
      label: "保單／證件編號",
      tokenPrefix: "POLICY_MASKED",
      weight: 14,
      regex: /\b(?:POL|INS|NO)[-_]?\d{4}[-_]?\d{5,10}\b/gi
    },
    {
      id: "PII_TW_ID",
      optionKey: "maskId",
      category: "pii",
      severity: "high",
      label: "台灣身分證字號 (校驗通過)",
      tokenPrefix: "ID_MASKED",
      weight: 25,
      regex: /\b[A-Z][1289]\d{8}\b/g,
      validator: isValidTaiwanId
    },
    {
      id: "PII_PHONE",
      optionKey: "maskPhone",
      category: "pii",
      severity: "medium",
      label: "手機號碼",
      tokenPrefix: "PHONE_MASKED",
      weight: 12,
      regex: /\b09\d{2}[-\s]?\d{3}[-\s]?\d{3}\b/g
    },
    {
      id: "PII_EMAIL",
      optionKey: "maskEmail",
      category: "pii",
      severity: "medium",
      label: "電子郵件",
      tokenPrefix: "EMAIL_MASKED",
      weight: 10,
      regex: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g
    },
    {
      id: "PII_ADDRESS",
      optionKey: "maskAddress",
      category: "pii",
      severity: "medium",
      label: "台灣通訊／帳單地址",
      tokenPrefix: "ADDRESS_MASKED",
      weight: 14,
      regex: /(?:台北市|臺北市|新北市|桃園市|台中市|臺中市|台南市|臺南市|高雄市|基隆市|新竹市|嘉義市|新竹縣|苗栗縣|彰化縣|南投縣|雲林縣|嘉義縣|屏東縣|宜蘭縣|花蓮縣|台東縣|臺東縣)[^\n，,。；;]{5,32}(?:號|樓|室)/g
    },
    {
      id: "PII_NAME",
      optionKey: "maskName",
      category: "pii",
      severity: "medium",
      label: "中文姓名（欄位上下文）",
      tokenPrefix: "NAME_MASKED",
      weight: 12,
      regex: /(?:持卡人|要保人|被保險人|代表人|聯絡人|客戶姓名)[：:]\s*([\u4e00-\u9fa5]{2,4})/g,
      captureGroup: 1
    }
  ];

  function hasOverlap(existingMatches, start, end) {
    for (let i = 0; i < existingMatches.length; i++) {
      const m = existingMatches[i];
      if (start < m.end && end > m.start) {
        return true;
      }
    }
    return false;
  }

  function getRiskLevel(score) {
    if (score === 0) return { key: "safe", label: "安全", status: "CLEAN" };
    if (score <= 25) return { key: "low", label: "低風險", status: "PROTECTED" };
    if (score <= 55) return { key: "medium", label: "中風險", status: "PROTECTED" };
    if (score <= 80) return { key: "high", label: "高風險", status: "SHIELDED" };
    return { key: "critical", label: "極高風險", status: "CRITICAL BLOCKED" };
  }

  function escapeRegExp(str) {
    return str.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  }

  function analyze(rawText, userOptions) {
    const text = typeof rawText === "string" ? rawText : "";
    const options = Object.assign({}, DEFAULT_OPTIONS, userOptions || {});
    const ignoredSet = new Set(Array.isArray(options.ignoredValues) ? options.ignoredValues : []);

    if (!text.trim()) {
      return {
        rawText: text,
        sanitizedText: "",
        matches: [],
        vault: {},
        piiCount: 0,
        injectionCount: 0,
        riskScore: 0,
        riskLevel: getRiskLevel(0),
        breakdown: { pii: {}, injection: {} }
      };
    }

    const matches = [];

    // 1. Built-in rules
    for (let r = 0; r < RULES.length; r++) {
      const rule = RULES[r];
      if (!options[rule.optionKey]) continue;

      const regex = new RegExp(rule.regex.source, rule.regex.flags);
      let match;
      while ((match = regex.exec(text)) !== null) {
        let value = match[0];
        let start = match.index;
        let end = start + value.length;

        if (rule.captureGroup && match[rule.captureGroup]) {
          value = match[rule.captureGroup];
          const offset = match[0].indexOf(value);
          start = match.index + offset;
          end = start + value.length;
        }

        if (end <= start) {
          regex.lastIndex++;
          continue;
        }
        if (ignoredSet.has(value)) continue;
        if (rule.validator && !rule.validator(value)) continue;

        if (!hasOverlap(matches, start, end)) {
          matches.push({
            ruleId: rule.id,
            category: rule.category,
            severity: rule.severity,
            label: rule.label,
            tokenPrefix: rule.tokenPrefix,
            fixedToken: rule.fixedToken || null,
            weight: rule.weight,
            value: value,
            start: start,
            end: end
          });
        }
      }
    }

    // 2. Custom user rules
    const customRules = Array.isArray(options.customRules) ? options.customRules : [];
    for (let c = 0; c < customRules.length; c++) {
      const cr = customRules[c];
      if (!cr || !cr.pattern || !cr.pattern.trim()) continue;
      let regex;
      try {
        regex = cr.isRegex ? new RegExp(cr.pattern, "gi") : new RegExp(escapeRegExp(cr.pattern.trim()), "gi");
      } catch (e) {
        continue;
      }
      let match;
      while ((match = regex.exec(text)) !== null) {
        const value = match[0];
        const start = match.index;
        const end = start + value.length;
        if (end <= start) {
          regex.lastIndex++;
          continue;
        }
        if (ignoredSet.has(value)) continue;
        if (!hasOverlap(matches, start, end)) {
          matches.push({
            ruleId: "CUSTOM_" + (cr.id || c),
            category: "pii",
            severity: "medium",
            label: "自訂規則：" + (cr.label || cr.pattern),
            tokenPrefix: (cr.token || "CUSTOM_MASKED").replace(/^\[|\]$/g, ""),
            fixedToken: null,
            weight: 15,
            value: value,
            start: start,
            end: end
          });
        }
      }
    }

    matches.sort(function (a, b) {
      return a.start - b.start;
    });

    // Build sanitized text & Reversible Token Vault
    let sanitizedText = "";
    let cursor = 0;
    let rawScore = 0;
    let piiCount = 0;
    let injectionCount = 0;
    const breakdown = { pii: {}, injection: {} };
    const vault = {};
    const valueToToken = {};
    const prefixCounter = {};

    for (let i = 0; i < matches.length; i++) {
      const m = matches[i];
      let token;

      if (m.fixedToken) {
        token = m.fixedToken;
      } else if (valueToToken[m.value]) {
        token = valueToToken[m.value];
      } else {
        prefixCounter[m.tokenPrefix] = (prefixCounter[m.tokenPrefix] || 0) + 1;
        token = "[" + m.tokenPrefix + "_" + prefixCounter[m.tokenPrefix] + "]";
        valueToToken[m.value] = token;
        vault[token] = m.value;
      }

      m.token = token;
      sanitizedText += text.slice(cursor, m.start) + token;
      cursor = m.end;
      rawScore += m.weight;

      if (m.category === "pii") {
        piiCount++;
        breakdown.pii[m.label] = (breakdown.pii[m.label] || 0) + 1;
      } else {
        injectionCount++;
        breakdown.injection[m.label] = (breakdown.injection[m.label] || 0) + 1;
      }
    }
    sanitizedText += text.slice(cursor);

    const riskScore = Math.min(100, rawScore);
    const riskLevel = getRiskLevel(riskScore);

    return {
      rawText: text,
      sanitizedText: sanitizedText,
      matches: matches,
      vault: vault,
      piiCount: piiCount,
      injectionCount: injectionCount,
      riskScore: riskScore,
      riskLevel: riskLevel,
      breakdown: breakdown
    };
  }

  /**
   * 本地端安全還原（Reversible Masking）
   * 將 AI 回覆中的 [NAME_MASKED_1] / [CARD_MASKED_1] 等佔位符於用戶本地端還原為原始值
   */
  function rehydrate(textWithTokens, vault) {
    if (!textWithTokens || !vault) return textWithTokens || "";
    let result = String(textWithTokens);
    const tokens = Object.keys(vault);
    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i];
      result = result.split(tok).join(vault[tok]);
    }
    return result;
  }

  global.FinGuard.Sanitizer = {
    analyze: analyze,
    rehydrate: rehydrate,
    isValidTaiwanId: isValidTaiwanId,
    isValidLuhn: isValidLuhn,
    DEFAULT_OPTIONS: DEFAULT_OPTIONS
  };
})(window);
