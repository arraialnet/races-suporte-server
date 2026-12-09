<?php
declare(strict_types=1);

/**
 * Fixed-window, database-backed rate limiter. Call before sensitive operations.
 * Bucket identifiers must be server-derived (trusted remote IP, normalized
 * account identifier, and global operation scope), never client-chosen.
 */
final class RateLimiter
{
    public function __construct(private PDO $db, private string $secret)
    {
        if (strlen($secret)<32) throw new InvalidArgumentException('Rate limit secret too short');
    }

    /** All buckets are incremented atomically, including refused attempts. */
    public function allow(array $rules): bool
    {
        if (!$rules || count($rules)>8) throw new InvalidArgumentException('Invalid rules');
        $now = time();
        $buckets = [];
        foreach ($rules as $rule) {
            [$scope,$identifier,$seconds,$limit] = $rule;
            if (!is_string($scope) || !is_string($identifier) || strlen($scope)>64 || strlen($identifier)>512 || !is_int($seconds) || $seconds<1 || !is_int($limit) || $limit<1 || $limit>1000000) {
                throw new InvalidArgumentException('Invalid rate limit');
            }
            $hash = hash_hmac('sha256',json_encode([$scope,$identifier,$seconds],JSON_THROW_ON_ERROR),$this->secret,true);
            $start = intdiv($now,$seconds)*$seconds;
            $key = bin2hex($hash).':'.$start;
            if (isset($buckets[$key])) throw new InvalidArgumentException('Duplicate rule');
            $buckets[$key] = [$hash,$start,$limit];
        }
        ksort($buckets);
        $this->db->beginTransaction();
        try {
            $upsert = $this->db->prepare('INSERT INTO races_support_limits(bucket,window_start,attempts) VALUES(?,?,1) ON DUPLICATE KEY UPDATE attempts=LEAST(attempts+1,1000001)');
            $select = $this->db->prepare('SELECT attempts FROM races_support_limits WHERE bucket=? AND window_start=?');
            $allowed = true;
            foreach ($buckets as [$hash,$start,$limit]) {
                $upsert->execute([$hash,$start]);
                $select->execute([$hash,$start]);
                $attempts = $select->fetchColumn();
                $select->closeCursor();
                if ($attempts===false || (int)$attempts>$limit) $allowed=false;
            }
            $this->db->commit();
            return $allowed;
        } catch (Throwable $e) {
            if ($this->db->inTransaction()) $this->db->rollBack();
            throw $e;
        }
    }
}
