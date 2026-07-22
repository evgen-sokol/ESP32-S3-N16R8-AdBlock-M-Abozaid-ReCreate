#pragma once
#include <stdint.h>

// Инициализация WS2812 на GPIO48
void led_indicator_init();

// Вызывать в loop() — manages LED timing/auto-off
void led_indicator_update();

// Вызывать при каждом DNS-запросе: blocked=true → RED, blocked=false → GREEN
void led_indicator_trigger(bool blocked);
