'use strict';
module.exports = {
  prefix: 'zovoPyProfile',
  triesKey: 'zovoPyProfile.proTrial',
  slot: '#protools',
  tools: [
    { id: 'auditPyProfile', title: 'Audit Python profile or trace', command: 'zovoPyProfile.auditPyProfile' },
    { id: 'diffPyProfile', title: 'Compare two Python profiles', command: 'zovoPyProfile.diffPyProfile' },
    { id: 'exportPyProfileInventory', title: 'Export Python profile report', command: 'zovoPyProfile.exportPyProfileInventory' },
  ],
};
