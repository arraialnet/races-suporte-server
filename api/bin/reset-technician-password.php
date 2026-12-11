<?php
declare(strict_types=1);

// Run interactively on the server. Never pass or log credentials as arguments.
if (PHP_SAPI !== 'cli' || !stream_isatty(STDIN) || !stream_isatty(STDOUT)) {
    exit(1);
}

try {
    fwrite(STDOUT, "E-mail do técnico: ");
    $email = strtolower(trim((string) fgets(STDIN)));
    if (!filter_var($email, FILTER_VALIDATE_EMAIL) || strlen($email) > 254) {
        fwrite(STDERR, "E-mail inválido.\n");
        exit(1);
    }
    $db = new PDO(getenv('RACES_DB_DSN'), getenv('RACES_DB_USER'), getenv('RACES_DB_PASSWORD'),
        [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_EMULATE_PREPARES => false]);
    $password = bin2hex(random_bytes(16));
    $hash = password_hash($password, PASSWORD_DEFAULT);
    $db->beginTransaction();
    $find = $db->prepare('SELECT id FROM races_support_technicians WHERE email=? AND enabled=1 FOR UPDATE');
    $find->execute([$email]);
    $id = $find->fetchColumn();
    if ($id === false) {
        $db->rollBack();
        fwrite(STDERR, "Técnico ativo não encontrado. Nada foi alterado.\n");
        exit(1);
    }
    $update = $db->prepare('UPDATE races_support_technicians SET password_hash=? WHERE id=?');
    $update->execute([$hash, $id]);
    if ($update->rowCount() !== 1) {
        throw new RuntimeException('Update failed');
    }
    $db->prepare('DELETE FROM races_support_tokens WHERE technician_id=?')->execute([$id]);
    $db->commit();
    fwrite(STDOUT, "Senha redefinida. MFA preservado. Guarde a senha e não compartilhe esta saída.\nNova senha: $password\n");
    sodium_memzero($password);
} catch (Throwable $error) {
    if (isset($db) && $db->inTransaction()) {
        $db->rollBack();
    }
    fwrite(STDERR, "Não foi possível confirmar a redefinição. Verifique a conexão e o banco.\n");
    exit(1);
}
