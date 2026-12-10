<?php
declare(strict_types=1);

// Run only on a trusted interactive server terminal. Never pass secrets as arguments.
require_once __DIR__.'/../src/TechnicianAuth.php';
function requiredEnv(string $name): string {
    $v=getenv($name);
    if ($v===false || $v==='') throw new RuntimeException("Missing configuration: ".$name);
    return $v;
}
function prompt(string $label): string {
    fwrite(STDERR,$label);
    $line=fgets(STDIN);
    if ($line===false) throw new RuntimeException('Input interrupted');
    return rtrim($line,"\r\n");
}
function base32(string $bytes): string {
    $alphabet='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    $buf=0; $bits=0; $out='';
    foreach (str_split($bytes) as $b) {
        $buf=($buf<<8)|ord($b); $bits+=8;
        while ($bits>=5) { $bits-=5; $out.=$alphabet[($buf>>$bits)&31]; }
        $buf &= (1<<$bits)-1;
    }
    if ($bits) $out.=$alphabet[($buf<<(5-$bits))&31];
    return $out;
}
try {
    if (PHP_SAPI!=='cli' || !stream_isatty(STDIN) || !stream_isatty(STDERR)) throw new RuntimeException('Interactive local terminal required');
    $email=strtolower(trim(prompt('E-mail: ')));
    $name=trim(prompt('Nome do técnico: '));
    if (!filter_var($email,FILTER_VALIDATE_EMAIL) || strlen($email)>254 || $name==='' || strlen($name)>120) throw new RuntimeException('Invalid identity');
    // Generate a high-entropy initial password rather than echoing typed input.
    $password=bin2hex(random_bytes(16));
    $secret=random_bytes(20);
    $key=base64_decode(requiredEnv('RACES_MFA_KEY'),true);
    if ($key===false || strlen($key)!==32) throw new RuntimeException('Invalid MFA key');
    $db=new PDO(requiredEnv('RACES_DB_DSN'),requiredEnv('RACES_DB_USER'),requiredEnv('RACES_DB_PASSWORD'),[PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION,PDO::ATTR_EMULATE_PREPARES=>false]);
    $db->exec("SET time_zone='+00:00'");
    $auth=new TechnicianAuth($db,$key,requiredEnv('RACES_DUMMY_HASH'));
    fwrite(STDERR,"Configure o autenticador localmente. Não compartilhe esta saída.\n");
    fwrite(STDERR,"Senha inicial: ".$password."\n");
    fwrite(STDERR,"Chave MFA: ".base32($secret)."\n");
    $otp=prompt('Código atual do autenticador: ');
    if (!preg_match('/\A[0-9]{6}\z/D',$otp) || !hash_equals(TechnicianAuth::totp($secret,intdiv(time(),30)),$otp)) throw new RuntimeException('MFA confirmation failed; no account created');
    $hash=password_hash($password,PASSWORD_DEFAULT);
    $encrypted=$auth->encryptTotp($secret);
    $stmt=$db->prepare('INSERT INTO races_support_technicians(email,display_name,password_hash,totp_encrypted,enabled) VALUES(?,?,?,?,1)');
    $stmt->execute([$email,$name,$hash,$encrypted]);
    sodium_memzero($password); sodium_memzero($secret);
    fwrite(STDERR,"Técnico cadastrado. Guarde as credenciais com segurança.\n");
} catch (Throwable $e) {
    fwrite(STDERR,"Cadastro não concluído. Verifique a configuração, o MFA e a existência do e-mail.\n");
    exit(1);
}
