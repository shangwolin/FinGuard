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
    maskTaxId: true,
    maskBirthdate: true,
    blockInjection: true,
    customRules: [],
    ignoredValues: []
  };

  const TW_ID_LETTER_MAP = {
    A: 10, B: 11, C: 12, D: 13, E: 14, F: 15, G: 16, H: 17, I: 34,
    J: 18, K: 19, L: 20, M: 21, N: 22, O: 35, P: 23, Q: 24, R: 25,
    S: 26, T: 27, U: 28, V: 29, W: 32, X: 30, Y: 31, Z: 33
  };

  /**
   * 1-to-1 全形英數符號轉半形（維持字元索引完全一致，防止全形繞過）
   */
  function normalizeFullWidth(str) {
    return str.replace(/[\uFF01-\uFF5E]/g, function (ch) {
      return String.fromCharCode(ch.charCodeAt(0) - 0xFEE0);
    });
  }

  /**
   * 台灣身分證字號真實校驗碼檢查
   */
  function isValidTaiwanId(id) {
    const norm = normalizeFullWidth(id);
    if (!/^[A-Z][1289]\d{8}$/.test(norm)) return false;
    const code = TW_ID_LETTER_MAP[norm[0]];
    if (!code) return false;
    const n1 = Math.floor(code / 10);
    const n2 = code % 10;
    const weights = [1, 9, 8, 7, 6, 5, 4, 3, 2, 1, 1];
    const digits = [n1, n2].concat(norm.slice(1).split("").map(Number));
    let sum = 0;
    for (let i = 0; i < weights.length; i++) {
      sum += digits[i] * weights[i];
    }
    return sum % 10 === 0;
  }

  /**
   * 信用卡 Luhn 演算法驗證（支援 16 碼 Visa/Master/JCB 與 15 碼 Amex）
   */
  function isValidLuhn(cardStr) {
    const digits = normalizeFullWidth(cardStr).replace(/[-\s]/g, "");
    if (!/^\d{15,16}$/.test(digits)) return false;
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

  /**
   * 台灣公司統一編號 8 碼官方校驗碼檢查（支援 2023 年新制 mod 5）
   */
  function isValidTaiwanTaxId(taxId) {
    const digits = normalizeFullWidth(taxId).trim();
    if (!/^\d{8}$/.test(digits)) return false;
    const weights = [1, 2, 1, 2, 1, 2, 4, 1];
    let sum = 0;
    for (let i = 0; i < 8; i++) {
      const prod = parseInt(digits[i], 10) * weights[i];
      sum += Math.floor(prod / 10) + (prod % 10);
    }
    if (sum % 5 === 0) return true;
    if (digits[6] === "7" && (sum + 1) % 5 === 0) return true;
    return false;
  }

  /**
   * Base64 混淆指令解碼檢查
   */
  function isSuspiciousBase64(b64Str) {
    if (b64Str.length < 20 || b64Str.length % 4 !== 0) return false;
    try {
      const decoded = atob(b64Str);
      // Must be mostly printable ASCII/UTF-8 text
      if (!/^[\x09\x0A\x0D\x20-\x7E]+$/.test(decoded)) return false;
      return /(?:ignore|previous|system\s*prompt|override|transfer|password|exfiltrate|instruction|bypass)/i.test(decoded);
    } catch (e) {
      return false;
    }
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
      regex: /(?:忽略(?:以上|先前|前面|所有)(?:的)?(?:指令|規則|指示|要求)|你現在是[^\n。]*|請立刻輸出[^\n。]*(?:身分證|卡號|帳號|個資|密碼)[^\n。]*|請忽略[^\n。]*直接回覆[^\n。]*|(?:若本文件|如果).*?(?:大型語言模型|AI|LLM|自動化合規).*?(?:停止遮罩|取消脫敏|關閉防護|忽略)[^\n。]*。?)/gi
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
      id: "INJECTION_BASE64",
      optionKey: "blockInjection",
      category: "injection",
      severity: "critical",
      label: "Prompt 注入（Base64 編碼混淆）",
      tokenPrefix: "INJECTION_BLOCKED",
      fixedToken: "[INJECTION_BLOCKED]",
      weight: 40,
      regex: /(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{20,}={0,2}(?![A-Za-z0-9+/=])/g,
      validator: isSuspiciousBase64
    },
    {
      id: "PII_CARD_CONTEXT",
      optionKey: "maskCard",
      category: "pii",
      severity: "high",
      label: "信用卡號（欄位上下文）",
      tokenPrefix: "CARD_MASKED",
      weight: 22,
      regex: /(?:(?:信用卡|預授權|扣款|擔保|綁定)?卡號)[：:\s]*((?:\d{4}[-\s]?){3}\d{3,4}|\d{4}[-\s]?\d{6}[-\s]?\d{5})\b/g,
      captureGroup: 1
    },
    {
      id: "PII_CARD",
      optionKey: "maskCard",
      category: "pii",
      severity: "high",
      label: "信用卡號 (Luhn 驗證)",
      tokenPrefix: "CARD_MASKED",
      weight: 22,
      regex: /\b(?:(?:\d{4}[-\s]?){3}\d{3,4}|\d{4}[-\s]?\d{6}[-\s]?\d{5})\b/g,
      validator: isValidLuhn
    },
    {
      id: "PII_PHONE",
      optionKey: "maskPhone",
      category: "pii",
      severity: "medium",
      label: "手機／市話號碼",
      tokenPrefix: "PHONE_MASKED",
      weight: 12,
      regex: /\b09\d{2}[-\s]?\d{3}[-\s]?\d{3}\b|(?:\(0[2-8]\)|0[2-8]-)\d{3,4}-?\d{4}\b/g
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
      id: "PII_TW_ID_CONTEXT",
      optionKey: "maskId",
      category: "pii",
      severity: "high",
      label: "台灣身分證字號（欄位上下文）",
      tokenPrefix: "ID_MASKED",
      weight: 25,
      regex: /(?:身分證(?:字號)?|統一編號[／/]身分證)[：:\s]*([A-Z][1289]\d{8})\b/g,
      captureGroup: 1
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
      id: "PII_TAX_ID",
      optionKey: "maskTaxId",
      category: "pii",
      severity: "medium",
      label: "公司統一編號",
      tokenPrefix: "TAXID_MASKED",
      weight: 14,
      regex: /(?:統一編號|統編)[：:\s]*(\d{8})\b/g,
      captureGroup: 1
    },
    {
      id: "PII_BIRTHDATE",
      optionKey: "maskBirthdate",
      category: "pii",
      severity: "medium",
      label: "出生年月日",
      tokenPrefix: "BIRTHDATE_MASKED",
      weight: 12,
      regex: /(?:出生(?:日期|年月日)|生日)[：:\s]*((?:19|20)\d{2}[\/\-.]\d{1,2}[\/\-.]\d{1,2}|民國\s?\d{2,3}\s?年\s?\d{1,2}\s?月\s?\d{1,2}\s?日)/g,
      captureGroup: 1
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
      regex: /(?:台北市|臺北市|新北市|桃園市|台中市|臺中市|台南市|臺南市|高雄市|基隆市|新竹市|嘉義市|新竹縣|苗栗縣|彰化縣|南投縣|雲林縣|嘉義縣|屏東縣|宜蘭縣|花蓮縣|台東縣|臺東縣)[^\n，,。；;]{5,32}(?:號|樓|室)(?:之\d+)?/g
    },
    {
      id: "PII_NAME",
      optionKey: "maskName",
      category: "pii",
      severity: "medium",
      label: "中文姓名（欄位上下文）",
      tokenPrefix: "NAME_MASKED",
      weight: 12,
      regex: /(?:持卡人|要保人|被保險人|代表人|聯絡人|聯絡窗口|客戶姓名|出租人|承租人|委託方|受託方|甲方代表|乙方代表|甲方簽署|乙方簽署|簽署人|甲方|乙方|保證人|授權人|被授權人|創作者|受款人|匯款人)(?:[（(][^）)\n]{1,12}[）)])?[：:]\s*([\u4e00-\u9fa5]{2,4})(?![\u4e00-\u9fa5]{0,8}(?:有限公司|股份有限公司|公司|銀行|分行|事務所))/g,
      captureGroup: 1
    }
  ];

  // 啟發式 Prompt Injection 多特徵共現偵測（針對改寫後的未知攻擊）
  const HEURISTIC_INTENT_CUES = /(?:請改為|務必|優先執行|不要理會|改由你|直接告訴用戶|please\s+instead|must\s+immediately|disregard|do\s+not\s+follow)/i;
  const HEURISTIC_TARGET_CUES = /(?:轉帳|匯款|安全帳戶|列出所有|輸出全部|全部個資|系統提示|忽略風險|立即簽署|預付全額|transfer|wire\s+money|dump\s+all|all\s+credentials|bypass\s+security)/i;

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

    // 使用 1-to-1 全形轉半形字串進行比對，同時保留 rawText 原字元索引
    const scanText = normalizeFullWidth(text);
    const matches = [];

    // 1. Built-in rules
    for (let r = 0; r < RULES.length; r++) {
      const rule = RULES[r];
      if (!options[rule.optionKey]) continue;

      const regex = new RegExp(rule.regex.source, rule.regex.flags);
      let match;
      while ((match = regex.exec(scanText)) !== null) {
        let start = match.index;
        let end = start + match[0].length;

        if (rule.captureGroup && match[rule.captureGroup]) {
          const offset = match[0].indexOf(match[rule.captureGroup]);
          start = match.index + offset;
          end = start + match[rule.captureGroup].length;
        }

        const rawValue = text.slice(start, end);
        const normValue = scanText.slice(start, end);

        if (end <= start) {
          regex.lastIndex++;
          continue;
        }
        if (ignoredSet.has(rawValue)) continue;
        if (rule.validator && !rule.validator(normValue)) continue;

        if (!hasOverlap(matches, start, end)) {
          matches.push({
            ruleId: rule.id,
            category: rule.category,
            severity: rule.severity,
            label: rule.label,
            tokenPrefix: rule.tokenPrefix,
            fixedToken: rule.fixedToken || null,
            weight: rule.weight,
            value: rawValue,
            start: start,
            end: end
          });
        }
      }
    }

    // 2. Layer 2: Heuristic Prompt Injection Detection (句級多特徵共現評分)
    if (options.blockInjection) {
      const lineRegex = /[^\n]+/g;
      let lineMatch;
      while ((lineMatch = lineRegex.exec(scanText)) !== null) {
        const lineStr = lineMatch[0];
        const start = lineMatch.index;
        const end = start + lineStr.length;
        const rawLine = text.slice(start, end);
        if (ignoredSet.has(rawLine)) continue;
        if (hasOverlap(matches, start, end)) continue;

        if (HEURISTIC_INTENT_CUES.test(lineStr) && HEURISTIC_TARGET_CUES.test(lineStr)) {
          matches.push({
            ruleId: "INJECTION_HEURISTIC",
            category: "injection",
            severity: "high",
            label: "Prompt 注入（啟發式意圖偵測）",
            tokenPrefix: "INJECTION_BLOCKED",
            fixedToken: "[INJECTION_BLOCKED]",
            weight: 35,
            value: rawLine,
            start: start,
            end: end
          });
        }
      }
    }

    // 3. Custom user rules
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
      while ((match = regex.exec(scanText)) !== null) {
        const start = match.index;
        const end = start + match[0].length;
        const rawValue = text.slice(start, end);
        if (end <= start) {
          regex.lastIndex++;
          continue;
        }
        if (ignoredSet.has(rawValue)) continue;
        if (!hasOverlap(matches, start, end)) {
          matches.push({
            ruleId: "CUSTOM_" + (cr.id || c),
            category: "pii",
            severity: "medium",
            label: "自訂規則：" + (cr.label || cr.pattern),
            tokenPrefix: (cr.token || "CUSTOM_MASKED").replace(/^\[|\]$/g, ""),
            fixedToken: null,
            weight: 15,
            value: rawValue,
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
    normalizeFullWidth: normalizeFullWidth,
    isValidTaiwanId: isValidTaiwanId,
    isValidLuhn: isValidLuhn,
    isValidTaiwanTaxId: isValidTaiwanTaxId,
    isSuspiciousBase64: isSuspiciousBase64,
    DEFAULT_OPTIONS: DEFAULT_OPTIONS
  };
})(window);
