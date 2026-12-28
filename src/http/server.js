'use strict';

const http = require('http');
const { URL } = require('url');
const { PUBLIC_LIVENESS_PING } = require('../config/env');
const { findOutputByPublicPath } = require('../config/runtime-config');
const { authorizeAdminRequest, requireHttpMethod } = require('../security/admin-auth');
const { handleListenStream } = require('../stream/proxy');
const { handleHls, handleSgaiAssetList, handleAdAsset } = require('../hls/sgai');
const {
  livenessHandler,
  healthHandler,
  reloadHandler,
  triggerBreakHandler,
  handleDecision,
  outputsHandler,
  debugHandler,
  clearCacheHandler,
} = require('./handlers');

function applyCommonServerTimeouts(server) {
  server.headersTimeout = 15000;
  server.keepAliveTimeout = 65000;
  // Never kill legitimate long-lived ICY listener streams with a generic requestTimeout.
  server.requestTimeout = 0;
  return server;
}

function isAdminPath(pathname) {
  return (
    pathname === '/health' ||
    pathname === '/ping' ||
    pathname === '/reload' ||
    pathname === '/admin/reload' ||
    pathname === '/trigger_break' ||
    pathname === '/decision' ||
    pathname === '/debug' ||
    pathname === '/outputs' ||
    pathname === '/clear_cache'
  );
}

function handleAdminRoute(req, res, url, server) {
  const p = url.pathname;
  if (p === '/ping' && PUBLIC_LIVENESS_PING) {
    if (!requireHttpMethod(req, res, ['GET', 'HEAD'])) return true;
    livenessHandler(req, res);
    return true;
  }

  if (!authorizeAdminRequest(req, res)) return true;

  if (p === '/health' || p === '/ping') {
    if (!requireHttpMethod(req, res, ['GET', 'HEAD'])) return true;
    if (p === '/ping') livenessHandler(req, res);
    else healthHandler(req, res, server);
    return true;
  }
  if (p === '/reload' || p === '/admin/reload') {
    if (!requireHttpMethod(req, res, 'POST')) return true;
    reloadHandler(req, res);
    return true;
  }
  if (p === '/trigger_break') {
    if (!requireHttpMethod(req, res, 'POST')) return true;
    triggerBreakHandler(req, res, url);
    return true;
  }
  if (p === '/clear_cache') {
    if (!requireHttpMethod(req, res, 'POST')) return true;
    clearCacheHandler(req, res);
    return true;
  }
  if (p === '/decision') {
    if (!requireHttpMethod(req, res, 'GET')) return true;
    handleDecision(req, res);
    return true;
  }
  if (p === '/debug') {
    if (!requireHttpMethod(req, res, 'GET')) return true;
    debugHandler(req, res);
    return true;
  }
  if (p === '/outputs') {
    if (!requireHttpMethod(req, res, 'GET')) return true;
    outputsHandler(req, res);
    return true;
  }
  return false;
}

function handlePublicRoute(req, res, url) {
  const p = url.pathname;
  if (p.startsWith('/hls/')) {
    if (!requireHttpMethod(req, res, ['GET', 'HEAD'])) return true;
    handleHls(req, res, url);
    return true;
  }
  if (p.startsWith('/sgai_assetlist/')) {
    if (!requireHttpMethod(req, res, ['GET', 'HEAD'])) return true;
    handleSgaiAssetList(req, res, url);
    return true;
  }
  if (p.startsWith('/adasset/')) {
    if (!requireHttpMethod(req, res, ['GET', 'HEAD'])) return true;
    handleAdAsset(req, res, url);
    return true;
  }

  const managedOutput = findOutputByPublicPath(p);
  if (managedOutput) {
    if (!requireHttpMethod(req, res, ['GET', 'HEAD'])) return true;
    handleListenStream(req, res, url);
    return true;
  }
  return false;
}

function createServer(options = {}) {
  const separateAdmin = Boolean(options.separateAdmin);
  const server = http.createServer((req, res) => {
    let url;
    try {
      url = new URL(req.url || '/', 'http://localhost');
    } catch (_) {
      res.writeHead(400, { 'Content-Type': 'text/plain' });
      return res.end('Bad request');
    }

    if (!separateAdmin && isAdminPath(url.pathname)) {
      return handleAdminRoute(req, res, url, server);
    }

    if (handlePublicRoute(req, res, url)) {
      return;
    }

    res.writeHead(404, { 'Content-Type': 'text/plain' });
    res.end('Not found');
  });

  return applyCommonServerTimeouts(server);
}

function createAdminServer(mainServer) {
  const adminServer = http.createServer((req, res) => {
    let url;
    try {
      url = new URL(req.url || '/', 'http://localhost');
    } catch (_) {
      res.writeHead(400, { 'Content-Type': 'text/plain' });
      return res.end('Bad request');
    }

    if (isAdminPath(url.pathname)) {
      return handleAdminRoute(req, res, url, mainServer || adminServer);
    }

    res.writeHead(404, { 'Content-Type': 'text/plain' });
    res.end('Not found');
  });

  return applyCommonServerTimeouts(adminServer);
}

module.exports = {
  createServer,
  createAdminServer,
  isAdminPath,
};
