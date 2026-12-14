<?php
declare(strict_types=1);

use App\Auth;
use App\Database;

require __DIR__ . '/vendor/autoload.php';

function escape(string $value): string
{
    return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function postString(string $key): string
{
    $value = $_POST[$key] ?? null;
    return is_string($value) ? $value : '';
}

$secure = isset($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== '' && $_SERVER['HTTPS'] !== 'off';
ini_set('session.use_strict_mode', '1');
session_name('lab3_session');
session_set_cookie_params(['path' => '/', 'secure' => $secure, 'httponly' => true, 'samesite' => 'Lax']);
session_start();
header('Content-Type: text/html; charset=UTF-8');
header('Cache-Control: no-store');
$_SESSION['csrf'] ??= bin2hex(random_bytes(32));

$user = null;
$error = null;
try {
    $auth = new Auth(Database::open(__DIR__ . '/storage'), $secure);
    $user = $auth->currentUser();
    if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'POST') {
        if (!hash_equals($_SESSION['csrf'], postString('csrf'))) {
            http_response_code(403);
            throw new RuntimeException('Форма устарела. Обновите страницу и повторите действие.');
        }
        $action = postString('action');
        if ($action === 'register' && $user === null) {
            $auth->register(trim(postString('username')), postString('password'), postString('theme'), postString('accent'));
        } elseif ($action === 'login' && $user === null) {
            $auth->login(trim(postString('username')), postString('password'));
        } elseif ($action === 'preferences' && $user !== null) {
            $auth->updatePreferences((int) $user['id'], postString('theme'), postString('accent'));
            $_SESSION['notice'] = 'Настройки сохранены.';
        } elseif ($action === 'logout' && $user !== null) {
            $auth->logout();
        } else {
            throw new RuntimeException('Действие недоступно.');
        }
        header('Location: /', true, 303);
        exit;
    }
} catch (PDOException $exception) {
    error_log($exception->getMessage());
    http_response_code(500);
    $error = 'Ошибка работы с базой данных. Проверьте настройки PHP и каталог storage.';
} catch (RuntimeException $exception) {
    $error = $exception->getMessage();
}

$notice = $_SESSION['notice'] ?? null;
unset($_SESSION['notice']);
$csrf = escape($_SESSION['csrf']);
$theme = $user['theme'] ?? 'light';
$accent = $user['accent'] ?? 'blue';
$themeOptions = Auth::THEMES;
$accentOptions = Auth::ACCENTS;
?>
<!doctype html>
<html lang="ru" data-theme="<?= escape($theme) ?>" data-accent="<?= escape($accent) ?>">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Лабораторная работа № 3 — Cookies</title>
    <link rel="stylesheet" href="/styles.css">
</head>
<body>
<main>
    <h1>Лабораторная работа № 3. Cookies</h1>
    <?php if ($error !== null): ?><p class="message" role="alert"><?= escape($error) ?></p><?php endif; ?>
    <?php if ($notice !== null): ?><p class="message" role="status"><?= escape($notice) ?></p><?php endif; ?>
    <?php if ($user !== null): ?>
        <p class="identity">Вы вошли как <strong><?= escape($user['username']) ?></strong>.</p>
        <p>Если закрыть браузер без выхода, действительная cookie восстановит вход и оформление при следующем открытии.</p>
        <form method="post">
            <h2>Настройки оформления</h2>
            <input type="hidden" name="csrf" value="<?= $csrf ?>">
            <input type="hidden" name="action" value="preferences">
            <label for="edit-theme">Тема</label>
            <select id="edit-theme" name="theme">
                <?php foreach ($themeOptions as $value => $label): ?>
                    <option value="<?= $value ?>" <?= $value === $theme ? 'selected' : '' ?>><?= escape($label) ?></option>
                <?php endforeach; ?>
            </select>
            <label for="edit-accent">Акцентный цвет</label>
            <select id="edit-accent" name="accent">
                <?php foreach ($accentOptions as $value => $label): ?>
                    <option value="<?= $value ?>" <?= $value === $accent ? 'selected' : '' ?>><?= escape($label) ?></option>
                <?php endforeach; ?>
            </select>
            <button>Сохранить настройки</button>
        </form>
        <form method="post" class="logout">
            <input type="hidden" name="csrf" value="<?= $csrf ?>">
            <button name="action" value="logout">Выйти</button>
        </form>
    <?php else: ?>
        <p>Войдите или создайте учебную учётную запись, чтобы проверить сохранение авторизации и оформления.</p>
        <div class="forms">
            <form method="post">
                <h2>Вход</h2>
                <input type="hidden" name="csrf" value="<?= $csrf ?>">
                <input type="hidden" name="action" value="login">
                <label for="login-user">Логин</label>
                <input id="login-user" name="username" autocomplete="username" required>
                <label for="login-password">Пароль</label>
                <input id="login-password" name="password" type="password" autocomplete="current-password" required>
                <button>Войти</button>
            </form>
            <form method="post">
                <h2>Регистрация</h2>
                <input type="hidden" name="csrf" value="<?= $csrf ?>">
                <input type="hidden" name="action" value="register">
                <label for="register-user">Логин</label>
                <input id="register-user" name="username" autocomplete="username" pattern="[a-zA-Z0-9_]{3,24}" required>
                <label for="register-password">Пароль (от 8 символов)</label>
                <input id="register-password" name="password" type="password" autocomplete="new-password" minlength="8" maxlength="72" required>
                <label for="register-theme">Тема</label>
                <select id="register-theme" name="theme">
                    <?php foreach ($themeOptions as $value => $label): ?><option value="<?= $value ?>"><?= escape($label) ?></option><?php endforeach; ?>
                </select>
                <label for="register-accent">Акцентный цвет</label>
                <select id="register-accent" name="accent">
                    <?php foreach ($accentOptions as $value => $label): ?><option value="<?= $value ?>"><?= escape($label) ?></option><?php endforeach; ?>
                </select>
                <button>Зарегистрироваться</button>
            </form>
        </div>
    <?php endif; ?>
</main>
</body>
</html>
