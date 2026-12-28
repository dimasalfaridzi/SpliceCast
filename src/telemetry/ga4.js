'use strict';

const https = require('https');
const crypto = require('crypto');
const { LEGACY_GA4_MEASUREMENT_ID, LEGACY_GA4_API_SECRET } = require('../config/env');
const { getOutputConfig } = require('../config/runtime-config');

function makeGaClientId(ip, ua) {
  const h = crypto.createHash('sha256');
  h.update(ip || '');
  h.update('::');
  h.update(ua || '');
  return h.digest('hex');
}

function sendGa4Event({ clientId, eventName, params = {}, timestampMicros, userLocation }) {
  const outputKey = params && params.station ? String(params.station) : '';
  const outputCfg = outputKey ? getOutputConfig(outputKey) : null;
  const measurementId = outputCfg && outputCfg.ga4_measurement_id
    ? String(outputCfg.ga4_measurement_id)
    : LEGACY_GA4_MEASUREMENT_ID;
  const apiSecret = outputCfg && outputCfg.ga4_api_secret
    ? String(outputCfg.ga4_api_secret)
    : LEGACY_GA4_API_SECRET;

  if (!measurementId || !apiSecret) return;
  if (!eventName) return;

  const payload = {
    client_id: clientId || 'anonymous',
    ...(userLocation ? { user_location: userLocation } : {}),
    events: [
      {
        name: eventName,
        params: {
          engagement_time_msec: params.engagement_time_msec || 1000,
          ...params,
        },
      },
    ],
  };

  if (timestampMicros) {
    payload.timestamp_micros = String(timestampMicros);
  }

  const body = JSON.stringify(payload);
  const options = {
    method: 'POST',
    hostname: 'www.google-analytics.com',
    port: 443,
    path:
      '/mp/collect?measurement_id=' +
      encodeURIComponent(measurementId) +
      '&api_secret=' +
      encodeURIComponent(apiSecret),
    headers: {
      'Content-Type': 'application/json',
      'Content-Length': Buffer.byteLength(body),
    },
  };

  const req = https.request(options, (res) => {
    res.on('data', () => {});
    res.on('end', () => {});
  });

  req.on('error', (err) => {
    console.error('GA4 event error:', err && err.message);
  });

  req.write(body);
  req.end();
}

module.exports = {
  makeGaClientId,
  sendGa4Event,
};
