'use strict';

const activeBreaks = {}; // { station: { until, id, dur } }

function openBreakWindow(station, dur, cap) {
  const ttl = Math.min(Math.max(1, dur), cap);
  const breakId = Date.now();
  activeBreaks[station] = { until: Date.now() + ttl * 1000, id: breakId, dur: ttl };
  console.log(`📝 Break window opened for ${station}, expires in ${ttl}s`);
  return activeBreaks[station];
}

function inBreakWindow(station) {
  const rec = activeBreaks[station];
  if (!rec) return false;
  const active = Date.now() < rec.until;
  if (!active) delete activeBreaks[station];
  return active;
}

function closeBreakWindow(station) {
  if (activeBreaks[station]) {
    delete activeBreaks[station];
    console.log(`📝 Break window closed for ${station}`);
  }
}

module.exports = {
  activeBreaks,
  openBreakWindow,
  inBreakWindow,
  closeBreakWindow,
};
