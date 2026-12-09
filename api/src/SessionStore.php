<?php
declare(strict_types=1);

/**
 * Internal persistence layer, not a public HTTP API.
 * Callers MUST authenticate the technician, verify endpoint key possession,
 * rate-limit code issuance/redemption, and verify consent before calling.
 * PDO must use exceptions, native prepares and UTC.
 */
final class SessionStore
{
    public function __construct(private PDO $db, private string $codeSecret)
    {
        if (strlen($codeSecret) < 32) {
            throw new InvalidArgumentException('Code secret too short');
        }
    }

    private function query(string $sql, array $params = []): PDOStatement
    {
        $stmt = $this->db->prepare($sql);
        $stmt->execute($params);
        return $stmt;
    }

    private function transaction(callable $fn): mixed
    {
        $this->db->beginTransaction();
        try {
            $result = $fn();
            $this->db->commit();
            return $result;
        } catch (Throwable $e) {
            if ($this->db->inTransaction()) {
                $this->db->rollBack();
            }
            throw $e;
        }
    }

    private function mac(string $code): string
    {
        return hash_hmac('sha256', 'RACES-CODE-V2:' . $code, $this->codeSecret, true);
    }

    private function event(string $id, string $type): void
    {
        $this->query('INSERT INTO races_support_events(session_id,event_type,created_at) VALUES(?,?,UTC_TIMESTAMP(6))', [$id,$type]);
    }

    /** Called only after authenticated technician authorization and throttling. */
    public function issue(int $technician, string $key): array
    {
        if ($technician <= 0 || strlen($key) !== 32) {
            throw new InvalidArgumentException('Invalid technician');
        }
        for ($i = 0; $i < 8; $i++) {
            $code = sprintf('%06d', random_int(0,999999));
            $id = random_bytes(16);
            $mac = $this->mac($code);
            try {
                return $this->transaction(function () use ($technician,$key,$code,$id,$mac) {
                    $this->query('DELETE FROM races_support_codes WHERE code_mac=? AND expires_at<=UTC_TIMESTAMP(6)', [$mac]);
                    $this->query("INSERT INTO races_support_sessions(id,technician_id,technician_key,created_at,code_expires_at) VALUES(?,?,?,UTC_TIMESTAMP(6),UTC_TIMESTAMP(6)+INTERVAL 10 MINUTE)", [$id,$technician,$key]);
                    $this->query("INSERT INTO races_support_codes(code_mac,session_id,expires_at) SELECT ?,id,code_expires_at FROM races_support_sessions WHERE id=?", [$mac,$id]);
                    $this->event($id,'issued');
                    return ['session'=>bin2hex($id),'code'=>$code,'expires_in'=>600];
                });
            } catch (PDOException $e) {
                if ((int)($e->errorInfo[1] ?? 0) !== 1062) {
                    throw $e;
                }
            }
        }
        throw new RuntimeException('Could not issue code');
    }

    /** Called after rate limiting and verification of the customer's key proof. */
    public function claim(string $code, string $key): ?string
    {
        if (!preg_match('/\A[0-9]{6}\z/D',$code) || strlen($key)!==32) {
            return null;
        }
        return $this->transaction(function () use ($code,$key) {
            $mac = $this->mac($code);
            $row = $this->query('SELECT session_id FROM races_support_codes WHERE code_mac=? AND expires_at>UTC_TIMESTAMP(6) FOR UPDATE', [$mac])->fetch(PDO::FETCH_ASSOC);
            if (!$row) return null;
            $id = $row['session_id'];
            $changed = $this->query("UPDATE races_support_sessions SET state='claimed',customer_key=?,claimed_at=UTC_TIMESTAMP(6) WHERE id=? AND state='pending' AND code_expires_at>UTC_TIMESTAMP(6) AND technician_key<>?", [$key,$id,$key])->rowCount();
            if ($changed !== 1) return null;
            $this->query('DELETE FROM races_support_codes WHERE code_mac=?', [$mac]);
            $this->event($id,'claimed');
            return bin2hex($id);
        });
    }

    private function sessionId(string $hex): string
    {
        if (!preg_match('/\A[0-9a-f]{32}\z/D',$hex)) {
            throw new InvalidArgumentException('Invalid session ID');
        }
        return hex2bin($hex);
    }

    /** Called after explicit customer consent and fresh key-possession proof. */
    public function authorize(string $session, string $customerKey): bool
    {
        $id = $this->sessionId($session);
        if (strlen($customerKey)!==32) return false;
        return $this->transaction(function () use ($id,$customerKey) {
            $n = $this->query("UPDATE races_support_sessions SET state='authorized',authorized_at=UTC_TIMESTAMP(6),session_expires_at=UTC_TIMESTAMP(6)+INTERVAL 2 HOUR WHERE id=? AND customer_key=? AND state='claimed' AND code_expires_at>UTC_TIMESTAMP(6)", [$id,$customerKey])->rowCount();
            if ($n !== 1) return false;
            $this->event($id,'authorized');
            return true;
        });
    }

    /** Only the authenticated owning technician or separately authorized admin may revoke. */
    public function revoke(string $session, int $technician): bool
    {
        $id = $this->sessionId($session);
        return $this->transaction(function () use ($id,$technician) {
            // Lock code before session, matching claim() lock ordering.
            $this->query('SELECT code_mac FROM races_support_codes WHERE session_id=? FOR UPDATE', [$id])->fetch();
            $n = $this->query("UPDATE races_support_sessions SET state='revoked',ended_at=UTC_TIMESTAMP(6) WHERE id=? AND technician_id=? AND state IN ('pending','claimed','authorized')", [$id,$technician])->rowCount();
            if ($n !== 1) return false;
            $this->query('DELETE FROM races_support_codes WHERE session_id=?', [$id]);
            $this->event($id,'revoked');
            return true;
        });
    }

    /** Internal lookup; never expose raw key material or trust this alone as proof. */
    public function active(string $session): ?array
    {
        $row = $this->query("SELECT s.technician_id,s.technician_key,s.customer_key,UNIX_TIMESTAMP(s.session_expires_at) AS expires_at FROM races_support_sessions s JOIN races_support_technicians t ON t.id=s.technician_id WHERE s.id=? AND s.state='authorized' AND s.session_expires_at>UTC_TIMESTAMP(6) AND t.enabled=1", [$this->sessionId($session)])->fetch(PDO::FETCH_ASSOC);
        return $row ?: null;
    }
    /** Only a customer proving possession of the enrolled key can end a session. */
    public function end(string $session,string $customerKey): bool
    {
        if (strlen($customerKey)!==32) return false;
        $id = $this->sessionId($session);
        return $this->transaction(function () use ($id,$customerKey) {
            $n = $this->query("UPDATE races_support_sessions SET state='ended',ended_at=UTC_TIMESTAMP(6) WHERE id=? AND customer_key=? AND state IN ('claimed','authorized')", [$id,$customerKey])->rowCount();
            if ($n!==1) return false;
            $this->event($id,'ended');
            return true;
        });
    }
    /** Only enrolled endpoints may inspect session state; technician also needs login. */
    public function status(string $session,string $key,?int $technician): ?array
    {
        if (strlen($key)!==32) return null;
        $r = $this->query("SELECT s.technician_id,s.technician_key,s.customer_key,s.state,t.display_name,t.enabled,CASE WHEN s.state IN ('pending','claimed') THEN s.code_expires_at<=UTC_TIMESTAMP(6) WHEN s.state='authorized' THEN s.session_expires_at<=UTC_TIMESTAMP(6) ELSE 0 END AS expired FROM races_support_sessions s JOIN races_support_technicians t ON t.id=s.technician_id WHERE s.id=?", [$this->sessionId($session)])->fetch(PDO::FETCH_ASSOC);
        if (!$r) return null;
        $isTech = hash_equals($r['technician_key'],$key) && $technician !== null && $technician === (int)$r['technician_id'];
        $isCustomer = $r['customer_key'] !== null && hash_equals($r['customer_key'],$key);
        if (!$isTech && !$isCustomer) return null;
        return ['state'=>!$r['enabled'] ? 'revoked' : ($r['expired'] ? 'expired' : $r['state']), 'technician'=>$r['display_name']];
    }
}
