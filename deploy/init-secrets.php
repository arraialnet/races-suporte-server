<?php
declare(strict_types=1);
// Run on the deployment host, not in CI. No private material is printed.
if (PHP_SAPI !== 'cli' || !extension_loaded('sodium')) exit(1);
umask(0077);
$dir=__DIR__;
$url=$argv[1]??'';
$p=parse_url($url);
if (count($argv)!==2 || !$p || ($p['scheme']??'')!=='https' || empty($p['host']) || ($p['path']??'')!=='/internal.php' || isset($p['user']) || isset($p['pass']) || isset($p['query']) || isset($p['fragment']) || preg_match('/[\s\x00-\x1f]/',$url)) {
    fwrite(STDERR,"Usage: php init-secrets.php https://api-host/internal.php\n"); exit(1);
}
$files=['db.env','api.env','relay.env'];
foreach ($files as $name) {
    if (file_exists($dir.'/'.$name) || is_link($dir.'/'.$name)) {
        fwrite(STDERR,"Existing configuration; refusing to overwrite.\n");exit(1);
    }
}
$password=bin2hex(random_bytes(32));
$token=bin2hex(random_bytes(32));
$pair=sodium_crypto_sign_keypair();
$public=base64_encode(sodium_crypto_sign_publickey($pair));
$random=fn()=>base64_encode(random_bytes(32));
$dummy=password_hash(bin2hex(random_bytes(32)),PASSWORD_DEFAULT);
$data=[
    'db.env'=>['MARIADB_ROOT_PASSWORD'=>bin2hex(random_bytes(32)),'MARIADB_DATABASE'=>'races','MARIADB_USER'=>'races','MARIADB_PASSWORD'=>$password],
    'api.env'=>['RACES_DB_DSN'=>'mysql:host=db;dbname=races;charset=utf8mb4','RACES_DB_USER'=>'races','RACES_DB_PASSWORD'=>$password,'RACES_RATE_SECRET'=>$random(),'RACES_CODE_SECRET'=>$random(),'RACES_MFA_KEY'=>$random(),'RACES_SIGN_SECRET'=>base64_encode(sodium_crypto_sign_secretkey($pair)),'RACES_DUMMY_HASH'=>$dummy,'RACES_INTERNAL_TOKEN'=>$token],
    'relay.env'=>['RACES_INTERNAL_URL'=>$url,'RACES_INTERNAL_TOKEN'=>$token,'RACES_ISSUER_PUBLIC_KEY'=>$public]
];
$created=[];
try {
    foreach ($data as $name=>$values) {
        $path=$dir.'/'.$name;
        $handle=fopen($path,'x');
        if (!$handle) throw new RuntimeException('Cannot create configuration');
        $created[]=$path;
        if (!chmod($path,0600)) throw new RuntimeException('Cannot secure configuration');
        foreach ($values as $k=>$v) {
            // Single quotes prevent Compose interpolation of password hash dollar signs.
            if (str_contains($v,"'") || str_contains($v,"\n")) throw new RuntimeException('Invalid value');
            $line=$k."='".$v."'\n";
            if (fwrite($handle,$line)!==strlen($line)) throw new RuntimeException('Write failed');
        }
        fclose($handle);
    }
} catch (Throwable $e) {
    foreach ($created as $path) @unlink($path);
    fwrite(STDERR,"Configuration creation failed; no generated credentials retained.\n");exit(1);
}
echo "Configuration created. Back up the private files securely.\n";
echo "RACES_V2_ISSUER_PUBLIC_KEY=".$public."\n";
