'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');
const code = fs.readFileSync(path.join(__dirname,'../public/assets/analytics.js'),'utf8');
const meter = (packets, bytes, wire) => ({
    max: 1, value: 0,
    getAttribute(name) { return {'data-packets':packets,'data-bytes':bytes,'data-wire-bytes':wire}[name]; }
});
const a = meter(2, 100, 170), b = meter(1, 300, 310), c = meter(0, 0, 0);
const control = {hidden:true};
const selector = {value:'packets',addEventListener(event, handler) { assert.equal(event,'change'); this.change=handler; }};
const chart = (...meters) => ({querySelectorAll() { return meters; }});
vm.runInNewContext(code, {document:{getElementById(id) { return id==='analytics-metric' ? selector : control; },querySelectorAll() { return [chart(a,b),chart(c)]; }}});
assert.equal(control.hidden,false);
assert.deepEqual([a.max,a.value,b.max,b.value,c.max,c.value],[2,2,2,1,1,0]);
selector.value='bytes'; selector.change();
assert.deepEqual([a.max,a.value,b.max,b.value],[300,100,300,300]);
selector.value='wire-bytes'; selector.change();
assert.deepEqual([a.max,a.value,b.max,b.value],[310,170,310,310]);
selector.value='unexpected'; selector.change();
assert.equal(a.value,170);
vm.runInNewContext(code,{document:{getElementById(){return null;}}});
console.log('M08 metric switch tests passed.');
