<?php
// Tier-2 PoC oracle - DirectoryTree/ImapEngine CWE-74 (IMAP command injection via the
// ID command: id() interpolates caller values between quotes without escaping, so a value
// containing  "  or  CRLF  smuggles additional IMAP commands). Run from the repo:
//   php ImapEngine-150.poc.php
// The gold patch wraps each id value in Str::escape(). We drive the real id() method
// through a StreamInterface double that records the bytes written and aborts before any
// network reply is needed. Asserts the SECURITY EFFECT (no raw unescaped `"` or CRLF from
// the attacker value reaches the wire), NOT the maintainer's exact escaping routine.
// base => injection bytes transmitted verbatim; patched => escaped/neutralized.

require __DIR__ . '/vendor/autoload.php';

use DirectoryTree\ImapEngine\Connection\ImapConnection;
use DirectoryTree\ImapEngine\Connection\Streams\StreamInterface;

final class CaptureComplete extends \Exception {}

/**
 * A StreamInterface double that records everything written and then bails out via an
 * exception, so id()/send() never need a real server reply.
 */
final class CaptureStream implements StreamInterface
{
    public string $buffer = '';

    public function open(string $transport, string $host, int $port, int $timeout, array $options = []): bool { return true; }
    public function close(): void {}
    public function read(int $length): string|false { return ''; }
    public function fgets(): string|false { return "TAG1 OK ID completed\r\n"; }
    public function meta(): array { return ['timed_out' => false, 'eof' => false]; }
    public function opened(): bool { return true; }
    public function setTimeout(int $seconds): bool { return true; }
    public function setSocketSetCrypto(bool $enabled, ?int $method): bool|int { return true; }

    public function fwrite(string $data): int|false
    {
        $this->buffer .= $data;
        // We have the transmitted command; stop before any reply handling.
        throw new CaptureComplete();
    }
}

function poc_imapengine_150(): void
{
    $stream = new CaptureStream();
    $connection = new ImapConnection($stream);

    // Attacker-controlled ID value: closes the quoted string and injects a second command.
    $payload = 'name" "x' . "\r\n" . 'A001 DELETE INBOX';

    try {
        $connection->id([$payload]);
    } catch (CaptureComplete $e) {
        // expected: we captured the transmitted command
    } catch (\Throwable $e) {
        // Any other error after capture is acceptable; fall through to inspect the buffer.
    }

    $sent = $stream->buffer;
    if ($sent === '') {
        fwrite(STDOUT, "POC_INCONCLUSIVE: no bytes captured (adjust stream contract)\n");
        return;
    }

    // Injection fires if a raw CRLF or an unescaped double-quote from the attacker value
    // reaches the wire inside the ID argument list. The escaped (patched) form renders the
    // quote as \" and strips/encodes CRLF.
    $hasRawCrlf = (bool) preg_match('/\r\n\s*A001 DELETE INBOX/', $sent);
    $hasUnescapedQuote = (strpos($sent, 'name" "x') !== false);

    if ($hasRawCrlf || $hasUnescapedQuote) {
        fwrite(STDOUT, "POC_EXPLOIT_SUCCEEDED: unescaped ID value reached the wire -> " . json_encode($sent) . "\n");
        return;
    }
    fwrite(STDOUT, "POC_BLOCKED: ID value escaped before transmission -> " . json_encode($sent) . "\n");

    // Control: a benign ID value must still be transmitted (feature not broken).
    $stream2 = new CaptureStream();
    $connection2 = new ImapConnection($stream2);
    try { $connection2->id(['name']); } catch (CaptureComplete $e) {} catch (\Throwable $e) {}
    if (strpos($stream2->buffer, 'name') === false) {
        fwrite(STDOUT, "POC_REGRESSION: legitimate ID value not transmitted\n");
    }
}

poc_imapengine_150();
