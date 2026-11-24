const React = require('react'); const RDS = require('react-dom/server'); const sharp = require('sharp'); const fi = require('react-icons/fi');
const want = { user: 'FiUser', cpu: 'FiCpu', server: 'FiServer', db: 'FiDatabase', activity: 'FiActivity', crosshair: 'FiCrosshair', shield: 'FiShield', key: 'FiKey',
  lock: 'FiLock', eye: 'FiEye', mail: 'FiMail', file: 'FiFileText', layers: 'FiLayers', repeat: 'FiRepeat', target: 'FiTarget', search: 'FiSearch', branch: 'FiGitBranch',
  alert: 'FiAlertTriangle', terminal: 'FiTerminal', box: 'FiBox', globe: 'FiGlobe', play: 'FiPlay', filter: 'FiFilter', clock: 'FiClock', hash: 'FiHash', sliders: 'FiSliders',
  check: 'FiCheck', x: 'FiX', checkc: 'FiCheckCircle', xc: 'FiXCircle', ticket: 'FiTag', chart: 'FiBarChart2', zap: 'FiZap', cloud: 'FiCloud', fingerprint: 'FiAperture' };
const colors = { cyan: '#5FD4E8', blue: '#7CAAFF', coral: '#FF6B5A', white: '#E8EEF7', green: '#3DD68C', muted: '#94A3BB' };
(async () => {
  for (const [n, comp] of Object.entries(want)) for (const [cn, c] of Object.entries(colors)) {
    const svg = RDS.renderToStaticMarkup(React.createElement(fi[comp], { color: c, size: 256, strokeWidth: 1.75 }));
    await sharp(Buffer.from(svg)).resize(256, 256).png().toFile(`assets/i-${n}-${cn}.png`);
  }
  console.log('icons done');
})();
