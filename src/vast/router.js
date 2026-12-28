'use strict';

const { getPrerollSettings } = require('../config/runtime-config');

function selectVastUrlsForOutput(outputCfg, station, trigger = 'url') {
  const mainVastUrl = outputCfg && outputCfg.vast_url ? String(outputCfg.vast_url) : '';
  const mainFallbackVastUrl = outputCfg && outputCfg.fallback_vast_url ? String(outputCfg.fallback_vast_url) : '';

  if (trigger === 'preroll') {
    // Pre-roll intentionally does not cascade to the mid-roll fallback VAST.
    const prerollCfg = getPrerollSettings(station, outputCfg);
    const primaryVastUrl = prerollCfg.mode === 'custom'
      ? prerollCfg.customVastUrl
      : mainVastUrl;

    return {
      primaryVastUrl: primaryVastUrl || '',
      fallbackVastUrl: '',
      cascadeOnNoFill: false,
    };
  }

  // Multi-VAST routing mode: 'cascade' (default), 'weighted', 'primary_only'
  const routingMode = String((outputCfg && outputCfg.vast_routing_mode) || 'cascade').toLowerCase();
  if (routingMode === 'primary_only') {
    return {
      primaryVastUrl: mainVastUrl,
      fallbackVastUrl: '',
      cascadeOnNoFill: false,
    };
  }

  if (routingMode === 'weighted') {
    const parsedWeight = parseInt((outputCfg && outputCfg.vast_primary_weight) ?? 70, 10);
    const primaryWeight = Math.max(0, Math.min(100, Number.isFinite(parsedWeight) ? parsedWeight : 70));
    const cascadeOnNoFill = outputCfg ? outputCfg.vast_cascade_on_no_fill !== false : true;
    const roll = Math.floor(Math.random() * 100) + 1;
    if (roll <= primaryWeight || !mainFallbackVastUrl) {
      return {
        primaryVastUrl: mainVastUrl,
        fallbackVastUrl: mainFallbackVastUrl,
        cascadeOnNoFill,
      };
    }
    return {
      primaryVastUrl: mainFallbackVastUrl,
      fallbackVastUrl: mainVastUrl,
      cascadeOnNoFill,
    };
  }

  return {
    primaryVastUrl: mainVastUrl,
    fallbackVastUrl: mainFallbackVastUrl,
    cascadeOnNoFill: outputCfg ? outputCfg.vast_cascade_on_no_fill !== false : true,
  };
}

module.exports = {
  selectVastUrlsForOutput,
};
