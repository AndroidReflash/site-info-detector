//! Константы storage (ingest/db/http API/zip).

/// Длина строки времени в формате `YYYY-MM-DDTHH:MM:SS` (UTC).
pub const TS_STR_LEN: usize = 19;

/// Индексы символов-разделителей в `YYYY-MM-DDTHH:MM:SS`.
pub const TS_YEAR_END: usize = 4;
pub const TS_MONTH_START: usize = 5;
pub const TS_MONTH_END: usize = 7;
pub const TS_DAY_START: usize = 8;
pub const TS_DAY_END: usize = 10;
pub const TS_HOUR_START: usize = 11;
pub const TS_HOUR_END: usize = 13;
pub const TS_MIN_START: usize = 14;
pub const TS_MIN_END: usize = 16;
pub const TS_SEC_START: usize = 17;
pub const TS_SEC_END: usize = 19;

/// Ожидаемые разделители в `YYYY-MM-DDTHH:MM:SS`.
pub const TS_SEP_DASH_1: u8 = b'-';
pub const TS_SEP_DASH_2: u8 = b'-';
pub const TS_SEP_T: u8 = b'T';
pub const TS_SEP_COLON_1: u8 = b':';
pub const TS_SEP_COLON_2: u8 = b':';

/// Секунд в сутках.
pub const SECS_PER_DAY: i64 = 86_400;
/// Секунд в часе.
pub const SECS_PER_HOUR: i64 = 3_600;
/// Секунд в минуте.
pub const SECS_PER_MIN: i64 = 60;
/// Миллисекунд в секунде.
pub const MILLIS_PER_SEC: i64 = 1_000;
/// Добавка миллисекунд для конца интервала (включительно до конца секунды).
pub const TS_END_MS_ADD: i64 = 999;

/// Максимум записей в экспорте `/api/export`.
pub const EXPORT_RECORDS_LIMIT_MAX: i64 = 1_000_000;
/// Лимит списка записей по умолчанию.
pub const LIST_LIMIT_DEFAULT: i64 = 200;
/// Минимальный лимит списка записей.
pub const LIST_LIMIT_MIN: i64 = 1;
/// Максимальный лимит списка записей.
pub const LIST_LIMIT_MAX: i64 = 1_000;

/// Размер чанка при массовом удалении по id.
pub const DELETE_IDS_CHUNK_SIZE: usize = 500;

/// Число колонок в INSERT в таблицу records.
pub const RECORDS_INSERT_COLUMNS_COUNT: usize = 11;

/// Ёмкость канала ingest (кадры от QUIC uni-стримов).
pub const INGEST_FRAME_CHANNEL_CAP: usize = 1024;

/// Имя файла по умолчанию, если после санитайса пусто.
pub const ZIP_DEFAULT_NAME: &str = "record";

/// ZIP: сигнатура local file header.
pub const ZIP_LFH_SIG: u32 = 0x0403_4b50;
/// ZIP: сигнатура central directory header.
pub const ZIP_CDH_SIG: u32 = 0x0201_4b50;
/// ZIP: сигнатура end of central directory.
pub const ZIP_EOCD_SIG: u32 = 0x0605_4b50;
/// ZIP: версия для записи/извлечения (2.0).
pub const ZIP_VERSION_20: u16 = 20;
/// ZIP: general purpose bit flag — UTF-8 имена.
pub const ZIP_GP_FLAG_UTF8: u16 = 0x0800;

/// Сдвиг месяца при расчёте дня года (m > 2 => m-3, иначе m+9).
pub const CIVIL_MONTH_SHIFT_MAR: i64 = 3;
/// Сдвиг месяца при расчёте дня года для января/февраля.
pub const CIVIL_MONTH_SHIFT_JAN: i64 = 9;
/// Коэффициенты для doy/mp по алгоритму Томохико Сано.
pub const CIVIL_MP_NUM_A: i64 = 153;
/// Свободное слагаемое в числителе mp.
pub const CIVIL_MP_NUM_B: i64 = 2;
/// Делитель в расчёте mp.
pub const CIVIL_MP_DIV: i64 = 5;
/// Коррекция года при m <= 2.
pub const CIVIL_YEAR_ADJ_IF_LE_FEB: i64 = 1;
/// Делители/слагаемые для yoe/doe.
pub const CIVIL_YOE_DIV_365: i64 = 365;
/// Делитель для високосной поправки yoe.
pub const CIVIL_YOE_DIV_4: i64 = 4;
/// Делитель для столетней поправки yoe.
pub const CIVIL_YOE_DIV_100: i64 = 100;
/// Число лет в эре civil-календаря.
pub const CIVIL_ERA_DIV: i64 = 400;
/// Смещение для отрицательной эры.
pub const CIVIL_ERA_OFF_NEG: i64 = 399;
/// Делитель в расчёте day-of-era для високосных.
pub const CIVIL_DOE_DIV_1460: i64 = 1_460;
/// Делитель в расчёте day-of-era для столетий.
pub const CIVIL_DOE_DIV_36524: i64 = 36_524;
/// Смещение в расчёте day-of-era последнего дня эры.
pub const CIVIL_DOE_DIV_146096: i64 = 146_096;
/// Смещение civil-эпохи до Unix-эпохи (дни).
pub const CIVIL_DAYS_OFFSET_TO_UNIX: i64 = 719_468;
/// Длина эры 400 лет в днях.
pub const CIVIL_ERA_DAYS_146097: i64 = 146_097;
/// Границы месяца/дня для валидации.
pub const CAL_MONTH_MIN: i64 = 1;
pub const CAL_MONTH_MAX: i64 = 12;
pub const CAL_DAY_MIN: i64 = 1;
pub const CAL_DAY_MAX: i64 = 31;

/// DOS date/time: дни до Unix-эпохи от civil-эпохи (алгоритм Томохико Сано).
pub const DOS_CIVIL_EPOCH_DAYS_OFFSET: i64 = CIVIL_DAYS_OFFSET_TO_UNIX;
/// DOS date/time: длина эры в днях (400 лет).
pub const DOS_ERA_DAYS: i64 = CIVIL_ERA_DAYS_146097;
/// DOS date/time: вспомогательные константы алгоритма.
pub const DOS_DOE_DIV_1460: i64 = CIVIL_DOE_DIV_1460;
pub const DOS_DOE_DIV_36524: i64 = CIVIL_DOE_DIV_36524;
pub const DOS_DOE_DIV_146096: i64 = CIVIL_DOE_DIV_146096;
pub const DOS_YEAR_BASE_1980: i64 = 1980;
pub const DOS_YEAR_MAX_OFFSET: i64 = 127;
pub const DOS_MONTH_ADD_IF_LE_2: i64 = 12;
pub const DOS_MONTH_SUB_IF_GT_2: i64 = 3;
/// Миллисекунды в секунде (для разборки ms -> sec).
pub const MILLIS_PER_SECOND: u64 = 1_000;
/// Порог mp для сдвига месяца civil-календаря.
pub const CIVIL_MONTH_ADJ_THRESHOLD: i64 = 10;
/// Месяц, после которого год инкрементируется (февраль).
pub const CIVIL_MONTH_LEAP_THRESHOLD: i64 = 2;
/// Поправка номера дня месяца.
pub const CIVIL_DAY_ADJUST: i64 = 1;
/// Ширина поля года в UTC-времени.
pub const UTC_TIME_YEAR_WIDTH: usize = 4;
/// Ширина полей месяца/дня/часа/минуты/секунды.
pub const UTC_TIME_FIELD_WIDTH: usize = 2;
/// Ширина поля миллисекунд.
pub const UTC_TIME_MILLIS_WIDTH: usize = 3;

/// Половина секунды для DOS time (сек/2).
pub const DOS_TIME_SECONDS_DIVISOR: u16 = 2;
/// DOS time: секунды в сутках для разложения.
pub const DOS_SECS_PER_DAY: i64 = 86_400;
pub const DOS_SECS_PER_HOUR: i64 = 3_600;
pub const DOS_SECS_PER_MIN: i64 = 60;
/// Сдвиги полей DOS time/date.
pub const DOS_TIME_HOUR_SHIFT: u16 = 11;
pub const DOS_TIME_MIN_SHIFT: u16 = 5;
pub const DOS_DATE_YEAR_SHIFT: u16 = 9;
pub const DOS_DATE_MONTH_SHIFT: u16 = 5;
