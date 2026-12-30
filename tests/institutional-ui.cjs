// Dependency-free checks for both language entry points and the local illustration.
const fs = require('node:fs');
const vm = require('node:vm');
const assert = require('node:assert/strict');
const js = fs.readFileSync('institutional-v2.js', 'utf8');
for (const [file, lang, other] of [['index.html','en','pt.html'], ['pt.html','pt-BR','index.html']]) {
  const html = fs.readFileSync(file, 'utf8');
  assert(html.includes('lang="'+lang+'"'));
  for (const id of ['research','products','solutions','company','contact','illustration','decision','reason','amount']) {
    assert(html.includes('id="'+id+'"'), file+' missing '+id);
  }
  for (const href of ['https://demo.vortexdfs.com/','https://vortexdfs.com/assessment', 'lab.html',other,'institutional-v2.css']) assert(html.includes('href="'+href+'"'),file+' missing '+href);
  assert(html.includes('src="institutional-v2.js"'));
  assert(html.includes('id="contact-email" class="mono">gustavo@vortexdfs.com</strong>'));
  assert(html.includes('data-copy="gustavo@vortexdfs.com"'));
  assert.equal((html.match(/to=gustavo%40vortexdfs\.com/g) || []).length, 2);
  assert(!html.includes('gugaokamoto1@gmail.com') && !html.includes('gugaokamoto1%40gmail.com'));
  assert(html.includes('https://mail.google.com/mail/?view=cm'));
  assert(html.includes('https://outlook.live.com/mail/0/deeplink/compose'));
  assert(!html.includes('href="mailto:'), 'Institutional contact must not depend on a desktop mail client');
  const buttons = [50, 900].map(amount => ({
    dataset: {amount: String(amount)}, attrs: {},
    addEventListener(event, callback) { this.onClick = callback; },
    setAttribute(key, value) { this.attrs[key] = value; }
  }));
  const nodes = {'#illustration': {dataset: {lang}, querySelectorAll() {return buttons;}}, '#amount':{}, '#result':{dataset:{}}, '#decision':{}, '#reason':{}};
  vm.runInNewContext(js, {document:{querySelector(selector) {return nodes[selector];}}});
  buttons[0].onClick();
  assert.equal(nodes['#result'].dataset.state, 'allow');
  assert(nodes['#decision'].textContent.startsWith('ALLOW'));
  assert.equal(buttons[0].attrs['aria-pressed'], 'true');
  buttons[1].onClick();
  assert.equal(nodes['#result'].dataset.state, 'reject');
  assert(nodes['#decision'].textContent.startsWith('REJECT'));
  assert.equal(buttons[1].attrs['aria-pressed'], 'true');
}
assert(!fs.readFileSync('lab.html','utf8').includes('buy.stripe.com'), 'Unreleased scanner must not expose a payment CTA');
assert(!fs.readFileSync('lab.html','utf8').includes('gugaokamoto1@gmail.com'), 'Experimental lab must not advertise the personal email');
console.log('Institutional portal language routes and demonstration behavior passed');
