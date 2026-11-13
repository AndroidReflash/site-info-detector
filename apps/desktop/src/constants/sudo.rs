/// Исполняемый файл sudo.
pub const SUDO_BIN: &str = "sudo";

/// Читать пароль sudo из stdin (`-S`).
pub const SUDO_READ_STDIN_FLAG: &str = "-S";

/// Не запрашивать ввод sudo (`-n`).
pub const SUDO_NONINTERACTIVE_FLAG: &str = "-n";

/// Только обновить кэш sudo без запуска модуля (`-v`).
pub const SUDO_VALIDATE_FLAG: &str = "-v";

/// Безопасная проверочная команда для `sudo -n true`.
pub const TRUE_BIN: &str = "true";

/// Локальный режим модуля.
pub const MODULE_LOCAL_FLAG: &str = "--local";

/// Сетевой режим модуля с указанием IPv4.
pub const MODULE_NETWORK_FLAG: &str = "--net";

/// Префикс loopback-адреса для выбора `--local`.
pub const LOOPBACK_IPV4_PREFIX: &str = "127.0.0.1:";

/// Текст sudo при неверном пароле.
pub const SORRY_TRY_AGAIN: &str = "Sorry, try again";

/// Сообщение UI при неверном пароле.
pub const SUDO_INVALID_PASSWORD: &str = "неверный пароль";
