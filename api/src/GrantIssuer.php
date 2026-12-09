<?php
declare(strict_types=1);

/** Internal signer; secret key stays on API host and never enters source control. */
final class GrantIssuer
{
    public function __construct(private SessionStore $sessions,private string $secretKey)
    {
        if (strlen($secretKey)!==SODIUM_CRYPTO_SIGN_SECRETKEYBYTES) {
            throw new InvalidArgumentException('Invalid signing key');
        }
    }

    /** Caller must verify fresh endpoint proof bound to session and audience;
     * technician callers must also have a current authenticated login.
     */
    public function issue(string $session,string $endpointKey,string $audience,?int $technicianId): ?array
    {
        if (!in_array($audience,['hbbs','hbbr'],true) || strlen($endpointKey)!==32) return null;
        $row = $this->sessions->active($session);
        if (!$row) return null;
        if (hash_equals($row['technician_key'],$endpointKey)) {
            if ($technicianId === null || $technicianId !== (int)$row['technician_id']) return null;
            $peerKey = $row['customer_key'];
            $endpoint = 'tech';
            $peer = 'customer';
        } elseif (hash_equals($row['customer_key'],$endpointKey)) {
            $peerKey = $row['technician_key'];
            $endpoint = 'customer';
            $peer = 'tech';
        } else {
            return null;
        }
        $now = time();
        $expires = min($now+60,(int)$row['expires_at']);
        if ($expires <= $now) return null;
        $payload = json_encode([
            'version'=>2,'session'=>$session,'endpoint'=>$endpoint,'peer'=>$peer,
            'endpoint_key'=>array_values(unpack('C*',$endpointKey)),
            'peer_key'=>array_values(unpack('C*',$peerKey)),
            'audience'=>$audience,'issued_at'=>$now,'expires_at'=>$expires
        ],JSON_THROW_ON_ERROR|JSON_UNESCAPED_SLASHES);
        return [
            'payload'=>base64_encode($payload),
            'signature'=>base64_encode(sodium_crypto_sign_detached($payload,$this->secretKey)),
            'expires_at'=>$expires
        ];
    }
}
