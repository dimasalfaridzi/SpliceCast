'use strict';

const http = require('http');
const { URL } = require('url');
const { findOutputByPublicPath } = require('../config/runtime-config');
const { handleListenStream } = require('../stream/proxy');
const { handleHls, handleSgaiAssetList, handleAdAsset } = require('../hls/sgai');
const {
  healthHandler,
  reloadHandler,
  triggerBreakHandler,
  handleDecision,
  outputsHandler,
  debugHandler,
  clearCacheHandler,
} = require('./handlers');

function createServer() {
  const server = http.createServer((req, res) => {
    const url = new URL(req.url, 'http://localhost');

    if (url.pathname === '/health' || url.pathname === '/ping') {
      return healthHandler(req, res, server);
    }
    if (url.pathname === '/reload' || url.pathname === '/admin/reload') {
      return reloadHandler(req, res);
    }
    if (url.pathname === '/trigger_break') return triggerBreakHandler(req, res, url);
    if (url.pathname === '/decision') return handleDecision(req, res);
    if (url.pathname === '/debug') return debugHandler(req, res);
    if (url.pathname === '/outputs') return outputsHandler(req, res);
    if (url.pathname.startsWith('/hls/')) return handleHls(req, res, url);
    if (url.pathname.startsWith('/sgai_assetlist/')) return handleSgaiAssetList(req, res, url);
    if (url.pathname.startsWith('/adasset/')) return handleAdAsset(req, res, url);
    if (url.pathname === '/clear_cache') return clearCacheHandler(req, res);

    const managedOutput = findOutputByPublicPath(url.pathname);
    if (managedOutput) {
      return handleListenStream(req, res, url);
    }

    res.writeHead(404, { 'Content-Type': 'text/plain' });
    res.end('Not found');
  });

  return server;
}

module.exports = {
  createServer,
};
