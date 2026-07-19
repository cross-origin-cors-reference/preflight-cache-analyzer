/*
 * Runs in the hidden DevTools page context. Its only job is registering the
 * panel; all real work happens in panel/panel.js once the panel is opened.
 */
'use strict';

chrome.devtools.panels.create(
  'Preflight',
  '',
  'panel/panel.html',
  function (panel) {
    if (chrome.runtime.lastError) {
      // Nothing user-visible exists yet at this point, so the DevTools console
      // for the extension is the only place this can usefully be reported.
      console.error('Preflight Cache Analyzer: could not create panel —',
        chrome.runtime.lastError.message);
      return;
    }
    // Let the panel know when it becomes visible so it can pick up the current
    // DevTools theme, which can change while the panel is detached.
    panel.onShown.addListener(function (panelWindow) {
      if (panelWindow && typeof panelWindow.onPanelShown === 'function') {
        panelWindow.onPanelShown();
      }
    });
  }
);
