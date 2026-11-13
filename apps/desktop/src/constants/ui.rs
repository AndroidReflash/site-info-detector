/// Ширина кнопки «Инфо».
pub const INFO_BUTTON_WIDTH: f32 = 72.0;

/// Высота кнопки «Инфо» и кнопок в информационном окне.
pub const INFO_BUTTON_HEIGHT: f32 = 28.0;

/// Размер шрифта обычной информации и кнопок.
pub const INFO_FONT_SIZE: f32 = 14.0;

/// Ширина блока модуля.
pub const BLOCK_WIDTH: f32 = 184.0;

/// Высота блока модуля.
pub const BLOCK_HEIGHT: f32 = 320.0;

/// Ширина стрелки между модулями.
pub const ARROW_WIDTH: f32 = 28.0;

/// Горизонтальный отступ между элементами.
pub const ITEM_SPACING_X: f32 = 8.0;

/// Вертикальный отступ между элементами.
pub const ITEM_SPACING_Y: f32 = 12.0;

/// Малый вертикальный отступ в информационном окне.
pub const ITEM_SPACING_Y_SMALL: f32 = 8.0;

/// Доля половины для центрирования.
pub const CENTER_FRACTION: f32 = 0.5;

/// Радиус угла блока модуля.
pub const CORNER_RADIUS: f32 = 4.0;

/// Толщина обводки.
pub const STROKE_WIDTH: f32 = 1.0;

/// Внутренний отступ блока модуля.
pub const INNER_PADDING: f32 = 10.0;

/// Высота верхней/нижней полосы блока.
pub const BAND_HEIGHT: f32 = 26.0;

/// Отступ внутри полосы.
pub const BAND_PADDING: f32 = 5.0;

/// Размер шрифта заголовка модуля.
pub const TITLE_FONT_SIZE: f32 = 16.0;

/// Число строк под заголовок.
pub const TITLE_LINE_COUNT: f32 = 2.0;

/// Высота строки Local/Network.
pub const MODE_HEIGHT: f32 = 26.0;

/// Высота поля адреса.
pub const ADDRESS_HEIGHT: f32 = 28.0;

/// Высота строки статуса.
pub const STATUS_HEIGHT: f32 = 22.0;

/// Размер кнопки power.
pub const POWER_SIZE: f32 = 72.0;

/// Отступ между секциями блока.
pub const GAP: f32 = 8.0;

/// Размер иконки Wi-Fi.
pub const WIFI_ICON_SIZE: f32 = 14.0;

/// Размер иконки сигнала.
pub const SIGNAL_ICON_SIZE: f32 = 14.0;

/// Размер шрифта числа подключений.
pub const SIGNAL_FONT_SIZE: f32 = 13.0;

/// Отступ между иконкой сигнала и числом.
pub const SIGNAL_GAP: f32 = 6.0;

/// Малый горизонтальный отступ.
pub const SPACING_X_SMALL: f32 = 6.0;

/// Размер шрифта выбора Local/Network.
pub const MODE_SELECT_FONT_SIZE: f32 = 13.0;

/// Размер шрифта порта.
pub const PORT_FONT_SIZE: f32 = 14.0;

/// Серый цвет подсказки IPv4.
pub const HINT_GRAY: u8 = 110;

/// Размер шрифта статуса.
pub const STATUS_FONT_SIZE: f32 = 14.0;

/// Размер шрифта ошибки.
pub const ERROR_FONT_SIZE: f32 = 12.0;

/// Размер шрифта стрелки.
pub const ARROW_FONT_SIZE: f32 = 20.0;

/// Цвет внешнего подключения, RGB.
pub const WIFI_EXTERNAL_COLOR: (u8, u8, u8) = (30, 136, 229);

/// Цвет активного сигнала, RGB.
pub const SIGNAL_ACTIVE_COLOR: (u8, u8, u8) = (56, 142, 60);

/// Цвет ошибки, RGB.
pub const ERROR_COLOR: (u8, u8, u8) = (255, 107, 107);

/// Цвет включённой кнопки power, RGB.
pub const POWER_ON_COLOR: (u8, u8, u8) = (211, 47, 47);

/// Цвет выключенной кнопки power, RGB.
pub const POWER_OFF_COLOR: (u8, u8, u8) = (56, 142, 60);

/// Ширина окна ввода sudo-пароля.
pub const SUDO_PROMPT_WIDTH: f32 = 200.0;

/// Высота окна ввода sudo-пароля.
pub const SUDO_PROMPT_HEIGHT: f32 = 150.0;

/// Ширина информационного окна.
pub const INFO_WINDOW_WIDTH: f32 = 420.0;

/// Базовый масштаб UI.
pub const UI_SCALE_BASE: f32 = 1.5;

/// Число модулей для расчёта ширины.
pub const MODULE_COUNT: f32 = 4.0;

/// Горизонтальный/вертикальный отступ при масштабировании.
pub const SCALE_PADDING: f32 = 24.0;

/// Минимальный масштаб и ноль для clamp.
pub const MIN_SCALE: f32 = 0.0;

/// Максимальный масштаб.
pub const MAX_SCALE: f32 = 1.0;

/// Доля знаменателя толщины Wi-Fi-линии.
pub const WIFI_STROKE_FACTOR: f32 = 2.0;

/// Делитель размера Wi-Fi-иконки.
pub const WIFI_SIZE_DIVISOR: f32 = 16.0;

/// Минимальная толщина Wi-Fi-линии.
pub const WIFI_MIN_STROKE: f32 = 1.0;

/// Доля размера Wi-Fi для центральной точки.
pub const WIFI_CIRCLE_FACTOR: f32 = 0.8;

/// Доля смещения центра power по Y.
pub const POWER_CENTER_Y_FACTOR: f32 = 0.14;

/// Доля радиуса power-кнопки.
pub const POWER_RADIUS_FACTOR: f32 = 0.28;

/// Множитель толщины power-линии.
pub const POWER_STROKE_FACTOR: f32 = 4.0;

/// Эталонный размер power-кнопки.
pub const POWER_BUTTON_REFERENCE_SIZE: f32 = 72.0;

/// Минимальная толщина power-линии.
pub const POWER_MIN_STROKE: f32 = 2.0;

/// Доля ширины маски power.
pub const POWER_MASK_WIDTH_FACTOR: f32 = 0.085;

/// Доля верхнего смещения маски power.
pub const POWER_MASK_TOP_FACTOR: f32 = 0.08;

/// Доля нижнего смещения маски power.
pub const POWER_MASK_BOTTOM_FACTOR: f32 = 0.2;

/// Доля верхней линии power.
pub const POWER_LINE_TOP_FACTOR: f32 = 0.055;

/// Доля нижней линии power.
pub const POWER_LINE_BOTTOM_FACTOR: f32 = 0.03;

/// Доля ширины полосы сигнала.
pub const SIGNAL_BAR_W_RATIO: f32 = 0.16;

/// Доля зазора сигнала.
pub const SIGNAL_GAP_RATIO: f32 = 0.08;

/// Число полос сигнала.
pub const SIGNAL_BAR_COUNT: f32 = 4.0;

/// Число зазоров сигнала.
pub const SIGNAL_GAP_COUNT: f32 = 3.0;

/// Высоты полос сигнала.
pub const SIGNAL_ICON_HEIGHT_LEVELS: [f32; 4] =
    [0.25, 0.45, 0.7, 1.0];

/// Радиусы Wi-Fi-дуг.
pub const WIFI_ARC_FACTORS: [f32; 3] = [0.32, 0.6, 0.88];

/// Число сегментов Wi-Fi-дуги.
pub const WIFI_ARC_STEPS: usize = 14;

/// Толщина обводки столбика сигнала.
pub const SIGNAL_RECT_STROKE_WIDTH: f32 = 1.0;
