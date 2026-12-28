'use strict';

let geoip = null;
try {
  geoip = require('geoip-lite');
} catch (_) {
  geoip = { lookup: () => null };
}

function getRealClientIp(req) {
  if (!req) return '127.0.0.1';
  const headers = req.headers || {};
  const candidates = [
    headers['cf-connecting-ip'],
    headers['true-client-ip'],
    headers['x-real-ip'],
    headers['x-forwarded-for'],
    req.socket && req.socket.remoteAddress,
  ];

  for (const raw of candidates) {
    if (!raw) continue;
    const first = String(raw).split(',')[0].trim();
    const clean = first.startsWith('::ffff:') ? first.slice(7) : first;
    if (clean && clean !== '127.0.0.1' && clean !== '::1' && clean !== 'localhost') {
      return clean;
    }
  }

  const fallback = req.socket && req.socket.remoteAddress ? req.socket.remoteAddress : '127.0.0.1';
  return fallback.startsWith('::ffff:') ? fallback.slice(7) : fallback;
}

function getGeoFromIp(ip) {
  try {
    if (!ip || !geoip || typeof geoip.lookup !== 'function') return {};
    const first = String(ip).split(',')[0].trim();
    if (!first) return {};

    const geo = geoip.lookup(first);
    if (!geo) return {};

    const country = geo.country || undefined;
    const region = geo.region || undefined;
    const city = geo.city || undefined;
    const ll = Array.isArray(geo.ll) && geo.ll.length === 2 ? geo.ll : undefined;

    let regionId;
    if (country && region) {
      regionId = region.includes('-') ? region : `${country}-${region}`;
    }

    return {
      country,
      region,
      city,
      ll,
      user_location: {
        ...(city ? { city } : {}),
        ...(regionId ? { region_id: regionId } : {}),
        ...(country ? { country_id: country } : {}),
      },
    };
  } catch (err) {
    console.error('GeoIP lookup error:', err && err.message);
    return {};
  }
}

module.exports = {
  getRealClientIp,
  getGeoFromIp,
};
