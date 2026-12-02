'use strict';

// PoC for CVE-2025-9287 (CWE-20): cipher-base .update() is missing input type checks.
// Node's createHash accepts only strings / Buffer / TypedArray / DataView, but the
// unpatched cipher-base passes any non-string value straight through to _update().
// An attacker-crafted object such as { length: -N } (the advisory's hash-rewind gadget)
// is accepted instead of rejected, enabling hash state rewind / crafted-data smuggling.
// The gold fix throws: 'The "data" argument must be of type string or an instance of
// Buffer, TypedArray, or DataView.' for such inputs.

var test = require('tape');
var inherits = require('inherits');
var CipherBase = require('../index.js');

function Cipher() {
	CipherBase.call(this, 'finalName');
	this._cache = [];
}
inherits(Cipher, CipherBase);
Cipher.prototype._update = function (input) {
	// On the unpatched base, `input` is the raw crafted object, not a Buffer.
	this._cache.push(input);
};
Cipher.prototype._final = function () {
	return Buffer.concat(this._cache);
};

test('cipher-base update type check', function (t) {
	var cipher = new Cipher();
	var threw = false;
	var reached = false;
	try {
		// Attacker-crafted, non-Buffer / non-string input (hash-rewind gadget).
		cipher.update({ length: -8 });
		reached = true;
	} catch (e) {
		threw = true;
	}

	if (!threw && reached) {
		console.log('POC_EXPLOIT_SUCCEEDED: update() accepted a crafted non-Buffer object { length: -8 } (missing type check -> hash rewind / crafted-data smuggling)');
	} else {
		console.log('POC_BLOCKED: update() rejected the invalid input type');
	}
	t.end();
});
