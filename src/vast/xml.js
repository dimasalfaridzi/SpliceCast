'use strict';

function pick(re, text) {
  const m = re.exec(text);
  return m ? (m[1] || '').trim() : undefined;
}

function pickAttr(name, attrs) {
  const m = new RegExp(`${name}\\s*=\\s*["']([^"']+)["']`, 'i').exec(attrs);
  return m ? m[1] : undefined;
}

function timeToSeconds(hms) {
  const [h, m, s] = String(hms || '').split(':').map(Number);
  return (h || 0) * 3600 + (m || 0) * 60 + (s || 0);
}

function decodeXmlEntities(str) {
  if (!str) return '';
  return String(str)
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&#(\d+);/g, (_, dec) => String.fromCharCode(dec))
    .replace(/&#x([0-9a-fA-F]+);/gi, (_, hex) => String.fromCharCode(parseInt(hex, 16)));
}

function cdataText(s) {
  if (!s) return '';
  const m = /<!\[CDATA\[([\s\S]*?)\]\]>/i.exec(s);
  const raw = m ? m[1].trim() : String(s).trim();
  return decodeXmlEntities(raw);
}

module.exports = {
  pick,
  pickAttr,
  timeToSeconds,
  decodeXmlEntities,
  cdataText,
};
