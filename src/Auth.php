<?php
declare(strict_types=1);

namespace App;

use PDO;
use PDOException;
use RuntimeException;

final class Auth
{
    private const TOKEN = 'lab3_auth';
    private const TTL = 604800;
    public const THEMES = ['light' => 'Светлая', 'dark' => 'Тёмная'];
    public const ACCENTS = ['blue' => 'Синий', 'green' => 'Зелёный', 'violet' => 'Фиолетовый'];

    public function __construct(private PDO $db, private bool $secure)
    {
    }

    public function currentUser(): ?array
    {
        $hash = $this->cookieHash();
        if ($hash === null) {
            return null;
        }
        $query = $this->db->prepare('SELECT u.id, u.username, u.theme, u.accent FROM users u JOIN login_tokens t ON t.user_id = u.id WHERE t.token_hash = ? AND t.expires_at > ?');
        $query->execute([$hash, time()]);
        $user = $query->fetch();
        if ($user === false) {
            $this->clearCookies();
            return null;
        }
        if (($_COOKIE['lab3_theme'] ?? null) !== $user['theme'] || ($_COOKIE['lab3_accent'] ?? null) !== $user['accent']) {
            $this->sendPreferences($user['theme'], $user['accent']);
        }
        return $user;
    }

    public function register(string $username, string $password, string $theme, string $accent): void
    {
        if (!preg_match('/\A[a-zA-Z0-9_]{3,24}\z/', $username)) {
            throw new RuntimeException('Логин: от 3 до 24 латинских букв, цифр или знаков подчёркивания.');
        }
        if (strlen($password) < 8 || strlen($password) > 72 || str_contains($password, "\0")) {
            throw new RuntimeException('Длина пароля должна быть от 8 до 72 байт, без нулевых символов.');
        }
        self::validatePreferences($theme, $accent);
        try {
            $insert = $this->db->prepare('INSERT INTO users (username, password_hash, theme, accent) VALUES (?, ?, ?, ?)');
            $insert->execute([$username, password_hash($password, PASSWORD_DEFAULT), $theme, $accent]);
        } catch (PDOException $exception) {
            if (($exception->errorInfo[0] ?? null) === '23000') {
                throw new RuntimeException('Такой логин уже занят.');
            }
            throw $exception;
        }
        $this->openLogin((int) $this->db->lastInsertId(), $theme, $accent);
    }

    public function login(string $username, string $password): void
    {
        $query = $this->db->prepare('SELECT id, password_hash, theme, accent FROM users WHERE username = ?');
        $query->execute([$username]);
        $user = $query->fetch();
        if (strlen($password) > 72 || str_contains($password, "\0") || $user === false || !password_verify($password, $user['password_hash'])) {
            throw new RuntimeException('Неверный логин или пароль.');
        }
        $this->openLogin((int) $user['id'], $user['theme'], $user['accent']);
    }

    public function updatePreferences(int $id, string $theme, string $accent): void
    {
        self::validatePreferences($theme, $accent);
        $update = $this->db->prepare('UPDATE users SET theme = ?, accent = ? WHERE id = ?');
        $update->execute([$theme, $accent, $id]);
        $this->sendPreferences($theme, $accent);
    }

    public function logout(): void
    {
        $hash = $this->cookieHash();
        if ($hash !== null) {
            $delete = $this->db->prepare('DELETE FROM login_tokens WHERE token_hash = ?');
            $delete->execute([$hash]);
        }
        $this->clearCookies();
        $_SESSION = [];
        session_regenerate_id(true);
    }

    private function openLogin(int $id, string $theme, string $accent): void
    {
        $token = bin2hex(random_bytes(32));
        $expires = time() + self::TTL;
        $cleanup = $this->db->prepare('DELETE FROM login_tokens WHERE expires_at <= ? OR token_hash = ?');
        $cleanup->execute([time(), $this->cookieHash()]);
        $insert = $this->db->prepare('INSERT INTO login_tokens (token_hash, user_id, expires_at) VALUES (?, ?, ?)');
        $insert->execute([hash('sha256', $token), $id, $expires]);
        session_regenerate_id(true);
        $this->sendCookie(self::TOKEN, $token, $expires);
        $this->sendPreferences($theme, $accent);
    }

    private function cookieHash(): ?string
    {
        $token = $_COOKIE[self::TOKEN] ?? null;
        return is_string($token) && preg_match('/\A[a-f0-9]{64}\z/', $token) ? hash('sha256', $token) : null;
    }

    private function sendPreferences(string $theme, string $accent): void
    {
        $this->sendCookie('lab3_theme', $theme, time() + self::TTL);
        $this->sendCookie('lab3_accent', $accent, time() + self::TTL);
    }

    private function clearCookies(): void
    {
        foreach ([self::TOKEN, 'lab3_theme', 'lab3_accent'] as $name) {
            $this->sendCookie($name, '', time() - 3600);
        }
    }

    private function sendCookie(string $name, string $value, int $expires): void
    {
        setcookie($name, $value, [
            'expires' => $expires,
            'path' => '/',
            'secure' => $this->secure,
            'httponly' => true,
            'samesite' => 'Lax',
        ]);
    }

    private static function validatePreferences(string $theme, string $accent): void
    {
        if (!isset(self::THEMES[$theme], self::ACCENTS[$accent])) {
            throw new RuntimeException('Выберите допустимую тему и цвет.');
        }
    }
}
