<?php
declare(strict_types=1);

/** Rate limit challenge creation and consumption at the HTTP boundary. */
final class EndpointProof
{
    private const ACTIONS = ['issue','claim','consent','grant','status','end'];
    private const DOMAIN = "RACES-API-V2-PROOF\0";

    public function __construct(private PDO $db) {}

    private static function check(string $action,string $key,string $context): void
    {
        if (!in_array($action,self::ACTIONS,true) || strlen($key)!==32 || strlen($context)>4096) {
            throw new InvalidArgumentException('Invalid proof parameters');
        }
    }

    /** Context bytes are the canonical action-specific request bytes. */
    public function create(string $action,string $key,string $context): string
    {
        self::check($action,$key,$context);
        $nonce = random_bytes(32);
        $stmt = $this->db->prepare('INSERT INTO races_support_challenges(nonce,action_name,endpoint_key,context_hash,expires_at) VALUES(?,?,?,?,UTC_TIMESTAMP(6)+INTERVAL 30 SECOND)');
        $stmt->execute([$nonce,$action,$key,hash('sha256',$context,true)]);
        return base64_encode($nonce);
    }

    public static function message(string $action,string $key,string $context,string $nonce): string
    {
        self::check($action,$key,$context);
        if (strlen($nonce)!==32) throw new InvalidArgumentException('Invalid nonce');
        return self::DOMAIN . $action . "\0" . $key . hash('sha256',$context,true) . $nonce;
    }

    /** Atomically consume exactly one matching challenge before signature verification. */
    public function consume(string $action,string $key,string $context,string $nonce,string $signature): bool
    {
        self::check($action,$key,$context);
        if (strlen($nonce)!==32 || strlen($signature)!==64) return false;
        $stmt = $this->db->prepare('DELETE FROM races_support_challenges WHERE nonce=? AND action_name=? AND endpoint_key=? AND context_hash=? AND expires_at>UTC_TIMESTAMP(6)');
        $stmt->execute([$nonce,$action,$key,hash('sha256',$context,true)]);
        if ($stmt->rowCount()!==1) return false;
        return sodium_crypto_sign_verify_detached($signature,self::message($action,$key,$context,$nonce),$key);
    }
}
