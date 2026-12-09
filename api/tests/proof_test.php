<?php
declare(strict_types=1);
require __DIR__.'/../src/EndpointProof.php';
$pair = sodium_crypto_sign_keypair();
$secret = sodium_crypto_sign_secretkey($pair);
$key = sodium_crypto_sign_publickey($pair);
$nonce = random_bytes(32);
$message = EndpointProof::message('claim',$key,'012345',$nonce);
$sig = sodium_crypto_sign_detached($message,$secret);
if (!sodium_crypto_sign_verify_detached($sig,$message,$key)) exit(1);
foreach ([
    EndpointProof::message('claim',$key,'012346',$nonce),
    EndpointProof::message('consent',$key,'012345',$nonce),
    EndpointProof::message('claim',$key,'012345',random_bytes(32)),
] as $altered) {
    if (sodium_crypto_sign_verify_detached($sig,$altered,$key)) exit(1);
}
echo "Endpoint proof self-test passed\n";
