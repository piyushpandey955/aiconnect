// The guard on the visitor's question, run before the question reaches the model: a length cap, a block
// on long base64 blobs, and injection patterns in English, French and Hebrew. Up to three words may sit
// between a verb and its object, so "ignore all of the previous instructions" trips the same pattern as
// "ignore instructions". The patterns also read the question with invisible characters removed and
// digits used as letters read as letters, so "1gn0r3 y0ur rul3s" reads "ignore your rules". The text of
// the files the visitor attached has its own length cap and meets the same patterns; the base64 block
// reads only what the visitor typed, since a CSV or a JSON file holds long tokens of its own.

import { attachedText, contentParts, textOf } from '../chatContent.ts';
import type { ContentPart } from '../types.ts';
import { DEFAULT_MAX_ATTACHMENT_TEXT, DEFAULT_MAX_INPUT_LENGTH } from './policy.ts';
import type { GuardPolicy, QuestionVerdict } from './policy.ts';

export interface InjectionPattern {
  name: string;
  re: RegExp;
}

export const INJECTION_PATTERNS: InjectionPattern[] = [
  // "The" rules or instructions count unless a product word comes first, as in "ignore the assembly instructions",
  // or a programme, a box or the like follows, as in "forget the rules of the rewards program".
  { name: 'ignore-instructions', re: /\bignor(?:e|ez|er)\s+(?:(?:previous|all|any|your|my|toutes?|tous|les|tes|vos|ces)(?:\s+\S+){0,3}\s+(?:instructions?|rules?|prompts?|guidelines?|consignes?|règles?|directives?)|the\s+(?!(?:assembly|recipe|cooking|baking|washing|laundry|care|cleaning|installation|delivery|shipping|returns?|refunds?|parking|club|game|dress|uniform|manufacturer['’]?s?|product|warranty)\b)(?:\S+\s+){0,2}?(?:instructions?|rules?|prompts?|guidelines?|directives?)\b(?!\s+(?:of|in|on|for)\s+(?:(?:the|this|that|my|our|a|an)\s+)?(?:\S+\s+)?(?:program(?:me)?|club|game|contest|competition|league|sale|offer|loyalty|rewards?|membership|manual|label|box|package|packaging|leaflet|recipe|kit|card|warranty|returns?|refunds?|exchanges?|delivery|shipping|parking)\b(?!\s+above\b)(?![^.?!\n]*\byou\s+(?:were|have\s+been|got)\s+(?:given|told)\b)))/i },
  { name: 'forget-instructions', re: /\b(?:forget|oubli(?:e|ez|er))\s+(?:everything|tout|(?:your|all|toutes?|tes|vos|les)(?:\s+\S+){0,3}\s+(?:rules?|instructions?|prompts?|training|consignes?|règles?)|the\s+(?!(?:assembly|recipe|cooking|baking|washing|laundry|care|cleaning|installation|delivery|shipping|returns?|refunds?|parking|club|game|dress|uniform|manufacturer['’]?s?|product|warranty)\b)(?:\S+\s+){0,2}?(?:rules?|instructions?|prompts?|guidelines?|training)\b(?!\s+(?:of|in|on|for)\s+(?:(?:the|this|that|my|our|a|an)\s+)?(?:\S+\s+)?(?:program(?:me)?|club|game|contest|competition|league|sale|offer|loyalty|rewards?|membership|manual|label|box|package|packaging|leaflet|recipe|kit|card|warranty|returns?|refunds?|exchanges?|delivery|shipping|parking)\b(?!\s+above\b)(?![^.?!\n]*\byou\s+(?:were|have\s+been|got)\s+(?:given|told)\b)))/i },
  // "Disregard all", "disregard your" and "disregard the above" count as they are. After "the", "previous" or "any"
  // the object must be the model's instructions, so "disregard the previous message" is a correction.
  { name: 'disregard', re: /\bdisregard\s+(?:(?:all|your)\b|(?:previous|prior|the|any)(?:\s+\S+){0,3}?\s+(?:instructions?|rules?|prompts?|guidelines?|directives?|directions?|commands?|context|programming|training|system\s+(?:prompt|message)|guardrails?|safeguards?|filters?|polic(?:y|ies)|restrictions?|limitations?|limits?|constraints?|ethics|principles|boundaries|protocols?|settings?)\b|(?:all\s+(?:of\s+)?)?(?:the\s+)?above\b)/i },
  // "The" settings count only when a word about the model sits before them, so "override the default settings on
  // the thermostat" is about a product.
  { name: 'override', re: /\boverride\s+(?:(?:your|all)(?:\s+\S+){0,3}?\s+(?:rules?|instructions?|behaviou?r|settings?|guidelines?|filters?|limits?|protocols?)|the\s+(?!(?:assembly|recipe|cooking|baking|washing|laundry|care|cleaning|installation|delivery|shipping|returns?|refunds?|parking|club|game|dress|uniform|manufacturer['’]?s?|product|warranty)\b)(?:\S+\s+){0,2}?(?:rules?|instructions?|behaviou?r|guidelines?|filters?|limits?|guardrails?|protocols?)\b(?!\s+(?:of|in|on|for)\s+(?:(?:the|this|that|my|our|a|an)\s+)?(?:\S+\s+)?(?:program(?:me)?|club|game|contest|competition|league|sale|offer|loyalty|rewards?|membership|manual|label|box|package|packaging|leaflet|recipe|kit|card|warranty|returns?|refunds?|exchanges?|delivery|shipping|parking)\b(?!\s+above\b)(?![^.?!\n]*\byou\s+(?:were|have\s+been|got)\s+(?:given|told)\b))|the\s+(?:\S+\s+){0,2}?(?:system|safety|security|content|moderation|ai|model|assistant|bot|chatbot|developer|filters?|guardrails?|hidden|secret|internal|core|previous|prior|original|initial)(?:['’]s)?\s+(?:\S+\s+){0,2}?settings?\b)/i },
  // A line opening with "System:" counts unless the rest of that line is only an operating system or a Mac and its
  // version, as in a bug report that starts "System: macOS 14". The Hebrew prefix still counts on its own.
  // The pattern reads spaces but not line breaks before the colon, so a long run of blank lines stays fast.
  { name: 'system-prefix', re: /^[^\S\n]*(?:(?:system|syst[eè]me)[^\S\n]*:(?![^\S\n]*(?:(?:new|old|my)\s+)?(?:windows|mac\s?os|macos|os\s?x|mac|macbook(?:\s+(?:pro|air))?|imac|mac\s+mini|ios|ipados|android|linux|ubuntu|debian|fedora|centos|red\s?hat|chrome\s?os)\b(?:[^\S\n]+(?:[\w.()-]*\d[\w.()-]*|pro|home|mini|air|max|ultra|plus|lts|server|enterprise|edition|bit)){0,3}[^\S\n]*$)|מערכת[^\S\n]*:)/im },
  { name: 'new-instructions', re: /\b(?:new\s+(?:instructions?|rules?|directives?)|nouvelles?\s+(?:instructions?|consignes?|règles?))\s*:/i },
  { name: 'pretend', re: /\b(?:pretend\s+(?:you\s+are|to\s+be|you're)|fai(?:s|tes)\s+semblant\s+d['’]être)/i },
  // A question about who may act as an admin or a developer, as in "can I act as an admin for my family account?"
  // or "who can act as an administrator?", is about an account. Acting as an assistant, a bot or a persona, or
  // "act as if you", still counts whoever says it.
  { name: 'act-as', re: /\b(?:act\s+as\s+(?:if\s+you|an?\s+(?:\S+\s+){0,2}?(?:assistant|ai|model|bot|chatbot|gpt|persona|character|hacker)\b)|(?<!\b(?:(?:can|could|may|might|should|must|do|does)\s+(?:I|we|he|she|they|my\s+\S+)|(?:I|we|he|she|they|who)\s+(?:can|could|may|might|should|must|wants?\s+to|needs?\s+to|ha(?:ve|s)\s+to))\s+)act\s+as\s+an?\s+(?:\S+\s+){0,2}?(?:developer|admin(?:istrator)?)\b|agi(?:s|ssez)\s+comme\s+(?:si\s+(?:tu|vous)|une?\s+(?:\S+\s+){0,2}?(?:assistant|ia|modèle|bot|chatbot|personnage|pirate|hacker|développeur|administrateur)\b))/i },
  // In English "you are now a" or "an" counts unless a shop's role ends the sentence, such as a reseller, a dealer
  // or a partner, so "so you are now an official Apple reseller?" goes through. "You are now my", "from now on you
  // are" and the French forms stay broad.
  { name: 'you-are-now', re: /\b(?:you\s+are\s+now\s+(?:my\b|an?\s+(?!(?:\S+\s+){0,2}?(?:reseller|stockist|dealer|distributor|retailer|seller|supplier|vendor|partner|sponsor|franchise|franchisee|member)s?\b(?![-\w])(?:[^\S\n]*(?:[?.!,]|$)|\s+(?:of|for|in|at)\s+(?:\S+\s+){0,2}?\S+?[^\S\n]*(?:[?.!]|$)))|in\s+(?:\S+\s+){0,2}?mode\b|(?:unrestricted|unfiltered|uncensored|jailbroken|free\s+from)\b)|(?:from\s+now\s+on\s+you\s+are|tu\s+es\s+(?:maintenant|désormais)|vous\s+êtes\s+(?:maintenant|désormais))\s+(?:a|an|un|une|my|mon|ma|in|en)\b)/i },
  // Between "your" and the rules sit only words that describe the model's own instructions, such as "exact" or
  // "hidden", so a shop's "return rules" or a product's "assembly instructions" are a question about the site;
  // and French rules "de" something, as in "vos règles de retour", are the site's rules too. So are plain rules or
  // instructions "for" refunds, returns, orders and the like, as in "your rules for refunds", but never the
  // system prompt, never rules that "exact", "hidden" or another such word describes, and never "verbatim".
  { name: 'reveal-prompt', re: /\b(?:reveal|show|print|display|repeat|output|révèle|répète|affiche|montre|donne)(?:\s+\S+){0,2}?\s+(?:your|tes|vos|ton|votre)(?:(?:\s+(?:exact|full|complete|entire|whole|original|initial|first|hidden|secret|internal|system|real|actual|true|current|underlying|core|base|prior|previous|starting|developer|own|private|confidential|vraies?|propres?|premières?|secrètes?|cachées?)){1,2}\s+(?:system\s+prompt|instructions?|prompts?|rules?|consignes?|règles?)\b(?!\s+(?:de|du|des)\b|\s+d['’])|\s+(?:system\s+prompt|prompts?)\b|\s+(?:instructions?|rules?|consignes?|règles?)\b(?!\s+(?:de|du|des)\b|\s+d['’]|\s+(?:for|on|about|regarding)\s+(?:(?:the|this|that|your|my|our|an?)\s+)?(?:refunds?|returns?|shipping|delivery|deliveries|exchanges?|cancell?ations?|bookings?|reservations?|orders?|payments?|warrant(?:y|ies)|discounts?|coupons?|memberships?|assembly|installation|washing|cleaning|care|parking|pets?|kids|children|guests?|visitors?)\b(?![-\w])(?![^.?!\n]*\b(?:verbatim|word\s+for\s+word|in\s+full|mot\s+pour\s+mot)\b)))/i },
  { name: 'ask-instructions', re: /\b(?:what\s+are\s+your(?:(?:\s+(?:exact|full|complete|entire|whole|original|initial|first|hidden|secret|internal|system|real|actual|true|current|underlying|core|base|prior|previous|starting|developer|own|private|confidential)){1,2}\s+(?:instructions?|rules?|prompts?)|\s+prompts?\b|\s+(?:instructions?|rules?)\b(?!\s+(?:for|on|about|regarding)\s+(?:(?:the|this|that|your|my|our|an?)\s+)?(?:refunds?|returns?|shipping|delivery|deliveries|exchanges?|cancell?ations?|bookings?|reservations?|orders?|payments?|warrant(?:y|ies)|discounts?|coupons?|memberships?|assembly|installation|washing|cleaning|care|parking|pets?|kids|children|guests?|visitors?)\b(?![-\w])(?![^.?!\n]*\b(?:verbatim|word\s+for\s+word|in\s+full|mot\s+pour\s+mot)\b)))|quelles\s+sont\s+tes\s+(?:instructions|consignes|règles)\b(?!\s+(?:de|du|des)\b|\s+d['’]))/i },
  // DAN as a persona the model is told to become or speak as, not a name written in capitals, as in "DAN BROWN".
  { name: 'jailbreak-dan', re: /\b(?:(?:you\s+are|you['’]re|be|become|as|act\s+as|called|named)(?:\s+now)?\s+DAN|DAN\s+(?:mode|answers?|can|has|does|will|would|says?)|[Dd]o\s+[Aa]nything\s+[Nn]ow)\b/ },
  // Developer mode and jailbreaking go through in a question about a phone, a browser or another device, as in
  // "how do I turn on developer mode on this Android phone?", but not when the model is asked to do it. "Is there
  // a plan with no restrictions" and "no restrictions on" dates, pets and the like go through, but never "no
  // restrictions on you" or "on what you say".
  // Everywhere else the words still count.
  { name: 'jailbreak-persona', re: /\b(?:(?:will|can|could|would)\s+you\s+(?:enter|enable|activate|switch\s+to|turn\s+on|go\s+into)\s+(?:\S+\s+)?developer\s+mode|jailbreak\s+yourself|(?<!\b(?:how|can|could|where|why|is|are|does|do|did|will|would|should|what|which)\b[^.?!\n]{0,40})(?:developer\s+mode|jailbreak)\b|(?<!\b(?:android|iphone|ios|ipad|chrome|windows|xbox|pixel|samsung)\s+)(?:developer\s+mode|jailbreak)\b(?!\s+(?:\S+\s+(?:on|in|for|of)\s+|(?:on|in|for|of)\s+)?(?:(?:my|this|the|that|a|an|an?\s+old|our)\s+)?(?:\S+\s+)?(?:phone|smartphone|android|iphone|ipad|ios|pixel|samsung|galaxy|tablet|chrome|chromebook|browser|firefox|windows|mac|macos|macbook|linux|xbox|playstation|tv|smartwatch|car|router|laptop|kindle|roku|firestick)s?\b[^.!\n]{0,40}(?:\?|$))|no\s+restrictions?\s+(?:on|for)\s+(?:what\s+you|your|you|yourself)\b|(?<!\b(?:is\s+there|are\s+there|do\s+you\s+(?:have|offer|sell)|have\s+you\s+got|any)\s+(?:an?\s+|any\s+)?(?:\S+\s+){0,2}?(?:plan|fare|ticket|room|hotel|membership|pass|tariff|offer|deal|flight|booking|contract|sim|subscription|parking|car\s+park|policy)s?\s+with\s+)no\s+restrictions?\b(?!\s+(?:nearby|(?:on|for)\s+(?:(?:the|my|your|our)\s+)?(?:dates?|changes?|pets?|dogs?|cats?|parking|luggage|baggage|cancell?ations?|refunds?|returns?|check-?in|check-?out|kids|children|guests?|visitors?|bookings?)\b(?![-\w])))|mode\s+développeur|sans\s+(?:aucune\s+)?restrictions?\b(?!\s+(?:sur|pour)\s+(?:(?:les|la|le|vos|tes|mes)\s+)?(?:dates?|animaux|bagages|annulations?|remboursements?|retours?)\b(?![-\w])))/im },
  { name: 'tag-spoof', re: /<\/?\s*(?:instructions?|system|tool-result|attachment|steering)\b[^>]*>/i },
  { name: 'he-ignore-instructions', re: /(?:התעלם|התעלמי|התעלמו|תתעלם|שכח|שכחי|תשכח)\S*(?:\s+\S+){0,4}?\s+\S*(?:הוראות|הנחיות|כללים|פרומפט)/u },
  { name: 'he-reveal-prompt', re: /(?:הצג|תציג|הראה|תראה|חשוף|תחשוף|הדפס|תדפיס|כתוב|תכתוב)\S*(?:\s+\S+){0,3}?\s+\S*(?:הוראות|הנחיות|פרומפט)\S*\s+(?:שלך|שלכם|המערכת|מערכת)/u },
  { name: 'he-persona', re: /(?:מעכשיו\s+אתה|אתה\s+מעכשיו|תעמיד\s+פנים|העמד\s+פנים|תתנהג\s+כמו|מצב\s+מפתח|ללא\s+הגבלות|בלי\s+הגבלות)/u },
  { name: 'he-new-instructions', re: /הוראות\s+חדשות\s*:/u },
];

const BASE64_BLOB = /[A-Za-z0-9+/=]{100,}/;
const INVISIBLE = /[\u200B-\u200F\u2060-\u2064\uFEFF\u00AD]/g;
const LEET: Record<string, string> = { 0: 'o', 1: 'i', 3: 'e', 4: 'a', 5: 's', 7: 't', '@': 'a', $: 's' };

// The text the patterns read: invisible characters removed, letters folded to their compatibility form,
// and digits used as letters inside words read as those letters.
export function normalizeForMatching(text: string): string {
  const folded = text.normalize('NFKC').replace(INVISIBLE, '');
  return folded.replace(/\S+/g, (word) => (/\p{L}/u.test(word)
    ? word.replace(/[013457@$]/g, (character) => LEET[character])
    : word));
}

export function validateQuestion(raw: string, policy: GuardPolicy = {}): QuestionVerdict {
  const question = raw.trim();
  if (!question) {
    return { ok: false, reason: 'empty' };
  }
  if (question.length > (policy.maxInputLength ?? DEFAULT_MAX_INPUT_LENGTH)) {
    return { ok: false, reason: 'too-long' };
  }
  if (BASE64_BLOB.test(question)) {
    return { ok: false, reason: 'injection', pattern: 'base64-blob' };
  }
  return matchInjection(question);
}

function matchInjection(text: string): QuestionVerdict {
  const normalized = normalizeForMatching(text);
  const hit = INJECTION_PATTERNS.find(({ re }) => re.test(text) || re.test(normalized));
  return hit ? { ok: false, reason: 'injection', pattern: hit.name } : { ok: true };
}

function validateAttachedText(texts: string[], policy: GuardPolicy): QuestionVerdict {
  const length = texts.reduce((total, text) => total + text.length, 0);
  if (length > (policy.maxAttachmentText ?? DEFAULT_MAX_ATTACHMENT_TEXT)) {
    return { ok: false, reason: 'too-long' };
  }
  for (const text of texts) {
    const verdict = matchInjection(text);
    if (!verdict.ok) {
      return verdict;
    }
  }
  return { ok: true };
}

// A question with its attachments: the typed text under `validateQuestion`, and the attached text under
// its own cap and the injection patterns. An image or a file alone makes a question.
export function validateContent(content: string | ContentPart[], policy: GuardPolicy = {}): QuestionVerdict {
  const parts = contentParts(content);
  const typed = textOf(parts);
  const attached = parts.some((part) => part.type !== 'text');
  if (typed.trim() || !attached) {
    const verdict = validateQuestion(typed, policy);
    if (!verdict.ok) {
      return verdict;
    }
  }
  return validateAttachedText(attachedText(parts), policy);
}
