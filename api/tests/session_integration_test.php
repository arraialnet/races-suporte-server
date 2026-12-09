<?php
declare(strict_types=1);
foreach (['SessionStore','TechnicianAuth','RateLimiter','EndpointProof','GrantIssuer'] as $class) require __DIR__.'/../src/'.$class.'.php';
function check(bool $ok,string $label): void {
    if (!$ok) throw new RuntimeException('Failed: '.$label);
    echo "PASS: $label\n";
}
$dsn=getenv('RACES_TEST_DSN');
if (!$dsn || !str_contains($dsn,'dbname=races_test;')) throw new RuntimeException('Disposable test database required');
$db=new PDO($dsn,getenv('RACES_TEST_USER'),getenv('RACES_TEST_PASSWORD'),[PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION,PDO::ATTR_EMULATE_PREPARES=>false]);
$db->exec("SET time_zone='+00:00'");
foreach (glob(__DIR__.'/../schema/*.sql') as $file) {
    foreach (explode(';',file_get_contents($file)) as $sql) {
        if (trim(preg_replace('/^--.*$/m','',$sql))!=='') $db->exec($sql);
    }
}
$hash=password_hash('disposable-test-password',PASSWORD_DEFAULT);
$auth=new TechnicianAuth($db,random_bytes(32),password_hash(bin2hex(random_bytes(32)),PASSWORD_DEFAULT));
$secret=random_bytes(20);
$stmt=$db->prepare('INSERT INTO races_support_technicians(email,display_name,password_hash,totp_encrypted,enabled) VALUES(?,?,?,?,1)');
$stmt->execute(['test@example.invalid','Test technician',$hash,$auth->encryptTotp($secret)]);
$tech=(int)$db->lastInsertId();
$otp=TechnicianAuth::totp($secret,intdiv(time(),30));
check($auth->login('test@example.invalid','wrong-password',$otp)===null,'wrong password refused');
$token=$auth->login('test@example.invalid','disposable-test-password',$otp);
check(is_string($token),'password and MFA accepted');
check($auth->login('test@example.invalid','disposable-test-password',$otp)===null,'MFA replay refused');
check((int)$auth->identity($token)['id']===$tech,'token identity');
$store=new SessionStore($db,random_bytes(32));
$tk=sodium_crypto_sign_keypair();
$ck=sodium_crypto_sign_keypair();
$tpub=sodium_crypto_sign_publickey($tk);
$cpub=sodium_crypto_sign_publickey($ck);
$issue=$store->issue($tech,$tpub);
$id=$issue['session'];
check(strlen($issue['code'])===6,'six-digit code');
check($store->claim($issue['code'],$tpub)===null,'same endpoint refused');
check($store->claim($issue['code'],$cpub)===$id,'claim accepted');
check($store->claim($issue['code'],random_bytes(32))===null,'code reuse refused');
check($store->active($id)===null,'no grant before consent');
check($store->status($id,random_bytes(32),null)===null,'unknown endpoint status refused');
check($store->authorize($id,random_bytes(32))===false,'wrong customer consent refused');
check($store->authorize($id,$cpub),'consent accepted');
check($store->active($id)!==null,'session active');
$issuerPair=sodium_crypto_sign_keypair();
$issuer=new GrantIssuer($store,sodium_crypto_sign_secretkey($issuerPair));
check($issuer->issue($id,$tpub,'hbbr',null)===null,'technician login required');
$grant=$issuer->issue($id,$tpub,'hbbr',$tech);
check($grant!==null && sodium_crypto_sign_verify_detached(base64_decode($grant['signature']),base64_decode($grant['payload']),sodium_crypto_sign_publickey($issuerPair)),'signed grant');
check($issuer->issue($id,$cpub,'hbbr',null)!==null,'customer grant');
$proof=new EndpointProof($db);
$nonce=base64_decode($proof->create('status',$cpub,$id));
$sig=sodium_crypto_sign_detached(EndpointProof::message('status',$cpub,$id,$nonce),sodium_crypto_sign_secretkey($ck));
check($proof->consume('status',$cpub,$id,$nonce,$sig),'endpoint proof');
check(!$proof->consume('status',$cpub,$id,$nonce,$sig),'proof replay refused');
$limit=new RateLimiter($db,random_bytes(32));
$rules=[['test','one',86400,2]];
check($limit->allow($rules) && $limit->allow($rules) && !$limit->allow($rules),'rate limit');
check($store->end($id,$cpub),'customer ends session');
check($issuer->issue($id,$cpub,'hbbr',null)===null,'ended grant refused');
$issue=$store->issue($tech,$tpub);
check($store->revoke($issue['session'],$tech),'technician revokes pending session');
check($store->claim($issue['code'],$cpub)===null,'revoked code refused');
$auth->logout($token);
check($auth->identity($token)===null,'logout invalidates token');
echo "Integration checks completed\n";
