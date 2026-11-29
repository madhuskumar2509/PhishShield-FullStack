import { db } from '../db/repository.ts';
import { analyzeUrl } from './urlAnalyzer.ts';

export interface HighlightSpan {
  start: number;
  end: number;
  text: string;
  category:
    | 'urgency-threat'
    | 'account-suspension'
    | 'credential-otp'
    | 'fake-reward'
    | 'payment-lure'
    | 'sender-impersonation'
    | 'suspicious-url';
  reason: string;
  weight: number;
}

const MESSAGE_RULES: Array<{
  category: HighlightSpan['category'];
  reason: string;
  weight: number;
  patterns: RegExp[];
}> = [
  {
    category: 'urgency-threat',
    reason: 'Creates artificial urgency or legal/financial threat to bypass careful verification.',
    weight: 16,
    patterns: [
      /\b(urgent|immediately|within 24 hours|final notice|act now|expires today|action required|legal action)\b/gi,
    ],
  },
  {
    category: 'account-suspension',
    reason: 'Claims account suspension or restriction to pressure immediate login.',
    weight: 20,
    patterns: [
      /\b(account (has been )?(suspended|locked|restricted|disabled|compromised)|unauthorized login attempt|unusual activity)\b/gi,
    ],
  },
  {
    category: 'credential-otp',
    reason: 'Requests passwords, PINs, OTP codes, or seed phrases — legitimate providers never ask via link.',
    weight: 26,
    patterns: [
      /\b(verify your password|confirm your (pin|otp|one-time passcode|cvv|ssn|recovery phrase|seed phrase)|enter your credentials|reset your security key)\b/gi,
    ],
  },
  {
    category: 'fake-reward',
    reason: 'Offers unsolicited prizes, cashback bonuses, or gift cards.',
    weight: 18,
    patterns: [
      /\b(congratulations|you have won|claim your (prize|reward|gift card|voucher|bonus)|free \$\d+|loyalty cash reward)\b/gi,
    ],
  },
  {
    category: 'payment-lure',
    reason: 'Pressures payment update, customs fee, or fake invoice settlement.',
    weight: 18,
    patterns: [
      /\b(payment declined|update billing|customs fee|redelivery fee|overdue invoice|wire transfer|refund pending)\b/gi,
    ],
  },
  {
    category: 'sender-impersonation',
    reason: 'Uses generic or mismatched security department impersonation phrasing.',
    weight: 12,
    patterns: [
      /\b(dear customer|dear valued user|security department|fraud prevention team|support desk|billing team)\b/gi,
    ],
  },
];

const URL_REGEX = /https?:\/\/[^\s<>"')]+|(?:[a-zA-Z0-9-]+\.)+(?:com|net|org|xyz|top|icu|click|buzz|shop|work|lat|sbs|cyou|tk|ml|gq|io|co|uk)(?:\/[^\s<>"')]*)?/gi;

export async function analyzeMessage(params: {
  content: string;
  sender?: string;
  channel: 'email' | 'sms';
  userId?: string;
  accessToken?: string;
  persistMetadata?: boolean;
}) {
  const text = params.content;
  const spans: HighlightSpan[] = [];
  const matchedCategories = new Set<string>();
  let score = 0;

  for (const rule of MESSAGE_RULES) {
    for (const regex of rule.patterns) {
      regex.lastIndex = 0;
      let match: RegExpExecArray | null;
      while ((match = regex.exec(text)) !== null) {
        spans.push({
          start: match.index,
          end: match.index + match[0].length,
          text: match[0],
          category: rule.category,
          reason: rule.reason,
          weight: rule.weight,
        });
        if (!matchedCategories.has(rule.category)) {
          score += rule.weight;
          matchedCategories.add(rule.category);
        }
      }
    }
  }

  // Sender impersonation check
  const senderNotes: string[] = [];
  if (params.sender && params.sender.trim()) {
    const s = params.sender.trim().toLowerCase();
    if (
      (s.includes('paypal') && !s.endsWith('@paypal.com')) ||
      (s.includes('amazon') && !s.endsWith('@amazon.com')) ||
      (s.includes('microsoft') && !s.endsWith('@microsoft.com')) ||
      (s.includes('chase') && !s.endsWith('@chase.com')) ||
      (s.includes('apple') && !s.endsWith('@apple.com'))
    ) {
      score += 22;
      matchedCategories.add('sender-impersonation');
      senderNotes.push(
        `Sender "${params.sender.trim()}" references a known brand but does not originate from the official domain.`
      );
    }
  }

  // Extract URLs and run through URL analyzer
  const extractedRawUrls = Array.from(new Set(text.match(URL_REGEX) || [])).slice(0, 5);
  const urlResults = [];

  for (const rawUrl of extractedRawUrls) {
    const res = await analyzeUrl({
      rawUrl,
      userId: params.userId,
      scanMode: 'message',
      persist: false,
      includeReputation: false,
      includeAiExplanation: false,
    });
    if (res.ok && res.scan) {
      urlResults.push(res.scan);
      if (res.scan.riskScore >= 40) {
        score += Math.round(res.scan.riskScore * 0.45);
        matchedCategories.add('suspicious-url');
        // Highlight URL occurrences in text
        let idx = text.indexOf(rawUrl);
        while (idx !== -1) {
          spans.push({
            start: idx,
            end: idx + rawUrl.length,
            text: rawUrl,
            category: 'suspicious-url',
            reason: `Embedded URL scored ${res.scan.riskScore}/100 (${res.scan.classification}).`,
            weight: 25,
          });
          idx = text.indexOf(rawUrl, idx + rawUrl.length);
        }
      }
    }
  }

  // Sort spans without overlaps for clean inline rendering
  spans.sort((a, b) => a.start - b.start || b.end - a.end);
  const cleanSpans: HighlightSpan[] = [];
  let lastEnd = 0;
  for (const sp of spans) {
    if (sp.start >= lastEnd) {
      cleanSpans.push(sp);
      lastEnd = sp.end;
    }
  }

  const finalScore = Math.max(0, Math.min(100, score));
  const classification: 'low-risk' | 'suspicious' | 'high-risk' =
    finalScore >= 65 ? 'high-risk' : finalScore >= 30 ? 'suspicious' : 'low-risk';

  const recommendations =
    classification === 'low-risk'
      ? [
          'No high-confidence social-engineering lures detected, though you should still verify unexpected requests independently.',
        ]
      : [
          'Do not click embedded links or reply with passwords, PINs, or one-time passcodes.',
          'Contact the organization directly via its official app or verified website.',
          'Delete or report the message to your IT security or mobile carrier spam service.',
        ];

  if (params.persistMetadata && params.userId) {
    // Privacy-preserving: never persist raw private message text
    await db.createMessageScan(
      {
        userId: params.userId,
        channel: params.channel,
        messageLength: text.length,
        storedContentRedacted: true,
        riskScore: finalScore,
        classification,
        extractedUrlsCount: extractedRawUrls.length,
        matchedCategories: Array.from(matchedCategories),
        recommendations,
      },
      params.accessToken
    );
  }

  return {
    channel: params.channel,
    riskScore: finalScore,
    classification,
    privacyNotice: 'Message text is analyzed in memory and is not stored in the database.',
    highlights: cleanSpans,
    senderNotes,
    extractedUrls: urlResults,
    matchedCategories: Array.from(matchedCategories),
    recommendations,
    analyzedAt: new Date().toISOString(),
  };
}
