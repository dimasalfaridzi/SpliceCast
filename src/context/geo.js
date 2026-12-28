'use strict';

const { resolveClientIp } = require('../security/proxy-trust');

let geoip = null;
try {
  geoip = require('geoip-lite');
} catch (_) {
  geoip = { lookup: () => null };
}

function getRealClientIp(req) {
  return resolveClientIp(req);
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
