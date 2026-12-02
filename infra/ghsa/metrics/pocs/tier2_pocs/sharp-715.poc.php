<?php
// Tier-2 PoC oracle - code16/sharp CWE-22 (path traversal via unsanitized file
// extension in FileUtil::explodeExtension).
// Run inside the repo:  ./vendor/bin/pest tests/Unit/Utils/Sharp715PoCTest.php
// (or drop the assertions into any Pest/PHPUnit test). Asserts the SECURITY EFFECT
// (path separators injected into the extension do NOT survive into the stored name),
// NOT the maintainer's wording. base => "/" survives in the extension; patched => stripped.

use Code16\Sharp\Utils\FileUtil;

it('does not let path separators survive in the extracted extension', function () {
    $fileUtil = new FileUtil();

    // Attacker filename whose "extension" smuggles a traversal path.
    [$name, $ext] = $fileUtil->explodeExtension('upload.ph/../../../evil');

    // A sanitized extension must contain no directory separators or traversal.
    $escaped = str_contains($ext, '/') || str_contains($ext, '\\') || str_contains($ext, '..');
    if ($escaped) {
        throw new Exception("POC_EXPLOIT_SUCCEEDED: path separators survived in extension -> '$ext'");
    }
    echo "POC_BLOCKED: extension sanitized -> '$ext'\n";

    // Control: an ordinary filename must still split into base + extension.
    [$n2, $e2] = $fileUtil->explodeExtension('document.txt');
    expect($e2)->toContain('txt');
    expect(str_contains($n2.$e2, '/'))->toBeFalse();
});
