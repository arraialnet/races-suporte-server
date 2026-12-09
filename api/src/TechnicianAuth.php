<?php
declare(strict_types=1);

/** Internal authentication service. HTTP layer must enforce TLS and rate limits. */
final class TechnicianAuth
{
    public function __construct(private PDO $db, private string $mfaKey, private string $dummyHash)
    {
        if (strlen($mfaKey) !== SODIUM_CRYPTO_SECRETBOX_KEYBYTES || password_get_info($dummyHash)['algo'] === null) {
            throw new InvalidArgumentException('Invalid authentication configuration');
        }
    }

    private function query(string $sql, array $params): PDOStatement
    {
        $s = $this->db->prepare($sql);
        $s->execute($params);
        return $s;
    }

    /** RFC 6238 TOTP, SHA-1, 30 seconds, six digits. Secret is raw binary. */
    public static function totp(string $secret, int $step): string
    {
        if ($step < 0 || strlen($secret) < 20) throw new InvalidArgumentException('Invalid TOTP inputs');
        $counter = pack('N2', intdiv($step,4294967296), $step % 4294967296);
        $h = hash_hmac('sha1',$counter,$secret,true);
        $offset = ord($h[19]) & 15;
        $n = unpack('N',substr($h,$offset,4))[1] & 0x7fffffff;
        return sprintf('%06d',$n % 1000000);
    }

    public function encryptTotp(string $secret): string
    {
        if (strlen($secret) < 20) throw new InvalidArgumentException('Secret too short');
        $nonce = random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
        return $nonce . sodium_crypto_secretbox($secret,$nonce,$this->mfaKey);
    }

    private function decryptTotp(string $encrypted): string|false
    {
        $n = SODIUM_CRYPTO_SECRETBOX_NONCEBYTES;
        if (strlen($encrypted) < $n + SODIUM_CRYPTO_SECRETBOX_MACBYTES) return false;
        return sodium_crypto_secretbox_open(substr($encrypted,$n),substr($encrypted,0,$n),$this->mfaKey);
    }

    /** Rate limits MUST be applied before this method. Generic failures only. */
    public function login(string $email, string $password, string $otp): ?string
    {
        if (strlen($email)>254 || strlen($password)>1024 || !preg_match('/\A[0-9]{6}\z/D',$otp)) return null;
        $row = $this->query('SELECT id,password_hash,totp_encrypted,enabled FROM races_support_technicians WHERE email=?', [strtolower(trim($email))])->fetch(PDO::FETCH_ASSOC);
        $ok = password_verify($password,$row ? $row['password_hash'] : $this->dummyHash);
        if (!$ok || !$row || !$row['enabled'] || !$row['totp_encrypted']) return null;
        $secret = $this->decryptTotp($row['totp_encrypted']);
        if ($secret === false || strlen($secret)<20) return null;
        try {
            $step = intdiv(time(),30);
            $matched = null;
            foreach ([$step-1,$step,$step+1] as $candidate) {
                if (hash_equals(self::totp($secret,$candidate),$otp)) $matched = $candidate;
            }
        } finally {
            sodium_memzero($secret);
        }
        if ($matched === null) return null;
        $token = bin2hex(random_bytes(32));
        $this->db->beginTransaction();
        try {
            $n = $this->query('UPDATE races_support_technicians SET totp_last_step=? WHERE id=? AND enabled=1 AND totp_last_step<? AND password_hash=? AND totp_encrypted=?', [$matched,$row['id'],$matched,$row['password_hash'],$row['totp_encrypted']])->rowCount();
            if ($n!==1) {
                $this->db->rollBack();
                return null;
            }
            $this->query('INSERT INTO races_support_tokens(token_hash,technician_id,created_at,expires_at) VALUES(?,?,UTC_TIMESTAMP(6),UTC_TIMESTAMP(6)+INTERVAL 12 HOUR)', [hash('sha256',$token,true),$row['id']]);
            $this->db->commit();
            return $token;
        } catch (Throwable $e) {
            if ($this->db->inTransaction()) $this->db->rollBack();
            throw $e;
        }
    }

    public function identity(string $token): ?array
    {
        if (!preg_match('/\A[0-9a-f]{64}\z/D',$token)) return null;
        $r = $this->query('SELECT t.id,t.display_name FROM races_support_tokens s JOIN races_support_technicians t ON t.id=s.technician_id WHERE s.token_hash=? AND s.expires_at>UTC_TIMESTAMP(6) AND t.enabled=1', [hash('sha256',$token,true)])->fetch(PDO::FETCH_ASSOC);
        return $r ?: null;
    }

    public function logout(string $token): void
    {
        $this->query('DELETE FROM races_support_tokens WHERE token_hash=?',[hash('sha256',$token,true)]);
    }
}
