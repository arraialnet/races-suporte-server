<?php
declare(strict_types=1);
ini_set('display_errors','0');
header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');
header('X-Content-Type-Options: nosniff');

function reply(int $status,array $data): never {
    http_response_code($status);
    echo json_encode($data,JSON_THROW_ON_ERROR|JSON_UNESCAPED_UNICODE);
    exit;
}
function envRequired(string $name): string {
    $v=getenv($name);
    if ($v===false || $v==='') throw new RuntimeException('Missing configuration');
    return $v;
}
function binary(string $v,int $size): string {
    $raw=base64_decode($v,true);
    if ($raw===false || strlen($raw)!==$size || base64_encode($raw)!==$v) throw new InvalidArgumentException('Invalid binary field');
    return $raw;
}
function field(array $a,string $name,int $max): string {
    if (!isset($a[$name]) || !is_string($a[$name]) || strlen($a[$name])>$max) throw new InvalidArgumentException('Invalid field');
    return $a[$name];
}
function sessionField(array $a): string {
    $v=field($a,'session',32);
    if (!preg_match('/\A[0-9a-f]{32}\z/D',$v)) throw new InvalidArgumentException('Invalid session');
    return $v;
}
function actionContext(string $action,array $a): string {
    return match ($action) {
        'issue'=>'',
        'claim'=>preg_match('/\A[0-9]{6}\z/D',$v=field($a,'code',6)) ? $v : throw new InvalidArgumentException('Invalid code'),
        'consent','status','end'=>sessionField($a),
        'grant'=>sessionField($a).':'.(in_array($v=field($a,'audience',4),['hbbs','hbbr'],true) ? $v : throw new InvalidArgumentException('Invalid audience')),
        default=>throw new InvalidArgumentException('Invalid action')
    };
}
try {
    // Set HTTPS=on at the trusted TLS terminator; never trust forwarded headers from callers.
    if (($_SERVER['HTTPS']??'')!=='on') reply(403,['error'=>'https_required']);
    if (($_SERVER['REQUEST_METHOD']??'')!=='POST') reply(405,['error'=>'method']);
    if (strtolower(trim(explode(';',$_SERVER['CONTENT_TYPE']??'')[0]))!=='application/json') reply(415,['error'=>'content_type']);
    $raw=file_get_contents('php://input',false,null,0,8193);
    if ($raw===false || strlen($raw)>8192) reply(413,['error'=>'body_size']);
    $a=json_decode($raw,true,16,JSON_THROW_ON_ERROR);
    if (!is_array($a) || array_is_list($a)) reply(400,['error'=>'invalid_request']);
    $op=field($a,'op',24);
    $ip=$_SERVER['REMOTE_ADDR']??'';
    if (!filter_var($ip,FILTER_VALIDATE_IP)) reply(403,['error'=>'invalid_origin']);
    $ip=bin2hex(inet_pton($ip));
    foreach (['SessionStore','TechnicianAuth','RateLimiter','EndpointProof','GrantIssuer'] as $class) require __DIR__.'/../src/'.$class.'.php';
    $db=new PDO(envRequired('RACES_DB_DSN'),envRequired('RACES_DB_USER'),envRequired('RACES_DB_PASSWORD'),[
        PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION,PDO::ATTR_EMULATE_PREPARES=>false
    ]);
    $db->exec("SET time_zone='+00:00'");
    $limits=new RateLimiter($db,binary(envRequired('RACES_RATE_SECRET'),32));
    if (!$limits->allow([['api-ip',$ip,60,180],['api-global','all',60,3000]])) reply(429,['error'=>'rate_limited']);
    $auth=new TechnicianAuth($db,binary(envRequired('RACES_MFA_KEY'),32),envRequired('RACES_DUMMY_HASH'));
    $token='';
    $header=$_SERVER['HTTP_AUTHORIZATION']??'';
    if ($header!=='') {
        if (!preg_match('/\ABearer ([0-9a-f]{64})\z/D',$header,$m)) reply(401,['error'=>'unauthorized']);
        $token=$m[1];
    }
    if ($op==='login') {
        $email=strtolower(trim(field($a,'email',254)));
        if (!$limits->allow([['login-ip',$ip,300,10],['login-account',$email,300,8],['login-global','all',60,100]])) reply(429,['error'=>'rate_limited']);
        $issued=$auth->login($email,field($a,'password',1024),field($a,'otp',6));
        if ($issued===null) reply(401,['error'=>'unauthorized']);
        reply(200,['token'=>$issued,'expires_in'=>43200]);
    }
    $identity=$token!=='' ? $auth->identity($token) : null;
    if ($token!=='' && !$identity) reply(401,['error'=>'unauthorized']);
    $tech=$identity ? (int)$identity['id'] : null;
    if ($op==='logout') {
        if (!$identity) reply(401,['error'=>'unauthorized']);
        $auth->logout($token);
        reply(200,['ok'=>true]);
    }
    $sessions=new SessionStore($db,binary(envRequired('RACES_CODE_SECRET'),32));
    if ($op==='revoke') {
        if ($tech===null) reply(401,['error'=>'unauthorized']);
        if (!$sessions->revoke(sessionField($a),$tech)) reply(404,['error'=>'unavailable']);
        reply(200,['ok'=>true]);
    }
    $action=$op==='challenge' ? field($a,'action',24) : $op;
    $context=actionContext($action,$a);
    if ($action==='issue' && $tech===null) reply(401,['error'=>'unauthorized']);
    $key=binary(field($a,'key',44),32);
    $proof=new EndpointProof($db);
    if ($op==='challenge') {
        if (!$limits->allow([['challenge-ip',$ip,60,120],['challenge-key',bin2hex($key),60,60]])) reply(429,['error'=>'rate_limited']);
        reply(200,['nonce'=>$proof->create($action,$key,$context),'expires_in'=>30]);
    }
    if ($action==='claim' && !$limits->allow([['claim-ip',$ip,600,8],['claim-key',bin2hex($key),600,8],['claim-code',$context,600,8],['claim-global','all',600,100]])) reply(429,['error'=>'rate_limited']);
    if ($action==='issue' && !$limits->allow([['issue-tech',(string)$tech,600,10]])) reply(429,['error'=>'rate_limited']);
    if (!$proof->consume($action,$key,$context,binary(field($a,'nonce',44),32),binary(field($a,'proof',88),64))) reply(403,['error'=>'invalid_proof']);
    switch ($action) {
        case 'issue':
            reply(201,$sessions->issue($tech,$key));
        case 'claim':
            $id=$sessions->claim($context,$key);
            if (!$id) reply(404,['error'=>'unavailable']);
            reply(200,['session'=>$id,'status'=>$sessions->status($id,$key,null)]);
        case 'consent':
            if (!$sessions->authorize($context,$key)) reply(404,['error'=>'unavailable']);
            reply(200,['ok'=>true]);
        case 'status':
            $status=$sessions->status($context,$key,$tech);
            if (!$status) reply(404,['error'=>'unavailable']);
            reply(200,$status);
        case 'end':
            if (!$sessions->end($context,$key)) reply(404,['error'=>'unavailable']);
            reply(200,['ok'=>true]);
        case 'grant':
            $issuer=new GrantIssuer($sessions,binary(envRequired('RACES_SIGN_SECRET'),64));
            $grant=$issuer->issue(sessionField($a),$key,field($a,'audience',4),$tech);
            if (!$grant) reply(403,['error'=>'unavailable']);
            reply(200,$grant);
    }
    reply(400,['error'=>'invalid_request']);
} catch (InvalidArgumentException|JsonException $e) {
    reply(400,['error'=>'invalid_request']);
} catch (Throwable $e) {
    // Do not log request bodies, credentials, codes, or SQL parameter values.
    error_log('RACES API internal failure: '.get_class($e));
    reply(503,['error'=>'unavailable']);
}
