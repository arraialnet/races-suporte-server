<?php
declare(strict_types=1);
if (PHP_SAPI!=='cli') exit(1);
try {
    $db=new PDO(getenv('RACES_DB_DSN'),getenv('RACES_DB_USER'),getenv('RACES_DB_PASSWORD'),[PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION]);
    $db->exec("SET time_zone='+00:00'");
    foreach ([
        'DELETE FROM races_support_challenges WHERE expires_at<=UTC_TIMESTAMP(6) LIMIT 5000',
        'DELETE FROM races_support_codes WHERE expires_at<=UTC_TIMESTAMP(6) LIMIT 5000',
        'DELETE FROM races_support_tokens WHERE expires_at<=UTC_TIMESTAMP(6) LIMIT 5000',
        'DELETE FROM races_support_limits WHERE window_start<UNIX_TIMESTAMP()-86400 LIMIT 5000'
    ] as $sql) $db->exec($sql);
    // Preserve session and event history; expiration is enforced by the API.
    echo "Cleanup completed\n";
} catch (Throwable $e) {fwrite(STDERR,"Cleanup failed\n");exit(1);}
