<?php
declare(strict_types=1);
ini_set('display_errors','0');
header('Content-Type: application/json');
header('Cache-Control: no-store');
function answer(int $status,array $body): never {
    http_response_code($status);
    echo json_encode($body,JSON_THROW_ON_ERROR);
    exit;
}
try {
    if (($_SERVER['HTTPS']??'')!=='on' || ($_SERVER['REQUEST_METHOD']??'')!=='POST') answer(403,['active'=>false]);
    $secret=getenv('RACES_INTERNAL_TOKEN');
    // Dedicated random 256-bit secret, separate from client and signing keys.
    if (!is_string($secret) || !preg_match('/\A[0-9a-f]{64}\z/D',$secret)) answer(503,['active'=>false]);
    if (!hash_equals('Bearer '.$secret,$_SERVER['HTTP_AUTHORIZATION']??'')) answer(401,['active'=>false]);
    $raw=file_get_contents('php://input',false,null,0,2049);
    if ($raw===false || strlen($raw)>2048) answer(400,['active'=>false]);
    $a=json_decode($raw,true,8,JSON_THROW_ON_ERROR);
    if (!is_array($a) || !is_string($a['session']??null) || !preg_match('/\A[0-9a-f]{32}\z/D',$a['session'])) answer(400,['active'=>false]);
    $role=$a['endpoint']??null;
    if (!in_array($role,['tech','customer'],true) || !is_string($a['key']??null)) answer(400,['active'=>false]);
    $key=base64_decode($a['key'],true);
    if ($key===false || strlen($key)!==32) answer(400,['active'=>false]);
    $db=new PDO(getenv('RACES_DB_DSN'),getenv('RACES_DB_USER'),getenv('RACES_DB_PASSWORD'),[PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION,PDO::ATTR_EMULATE_PREPARES=>false]);
    $db->exec("SET time_zone='+00:00'");
    $stmt=$db->prepare("SELECT s.technician_key,s.customer_key,UNIX_TIMESTAMP(s.session_expires_at) AS expires_at FROM races_support_sessions s JOIN races_support_technicians t ON t.id=s.technician_id WHERE s.id=? AND s.state='authorized' AND s.session_expires_at>UTC_TIMESTAMP(6) AND t.enabled=1");
    $stmt->execute([hex2bin($a['session'])]);
    $r=$stmt->fetch(PDO::FETCH_ASSOC);
    if (!$r || !hash_equals($r[$role==='tech'?'technician_key':'customer_key'],$key)) answer(403,['active'=>false]);
    answer(200,['active'=>true,'expires_at'=>(int)$r['expires_at']]);
} catch (Throwable $e) {
    error_log('RACES internal authorization failure: '.get_class($e));
    answer(503,['active'=>false]);
}
