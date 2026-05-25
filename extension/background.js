// ShieldScan background service worker
// Minimal — analysis happens on demand from popup.js
chrome.runtime.onInstalled.addListener(() => {
  console.log('ShieldScan installed.');
});
