#include "led_indicator.h"
#include <Adafruit_NeoPixel.h>

#define LED_PIN         48
#define NUM_LEDS        1
#define LED_RED_MS      500   // как долго гореть красным
#define LED_GREEN_MS    200   // как долго гореть зелёным

static Adafruit_NeoPixel led(NUM_LEDS, LED_PIN, NEO_GRB + NEO_KHZ800);

enum LedState { LED_STATE_OFF, LED_STATE_RED, LED_STATE_GREEN };
static LedState state = LED_STATE_OFF;
static uint32_t ledTimerStart = 0;

static void setColor(uint8_t r, uint8_t g, uint8_t b) {
    led.setPixelColor(0, led.Color(r, g, b));
    led.show();
}

void led_indicator_init() {
    led.begin();
    setColor(0, 0, 0);       // выключен при старте
    Serial.println("[led] WS2812 on GPIO48 ready");
}

void led_indicator_update() {
    if (state == LED_STATE_OFF) return;
    uint32_t elapsed = millis() - ledTimerStart;
    uint32_t limit = (state == LED_STATE_RED) ? LED_RED_MS : LED_GREEN_MS;
    if (elapsed >= limit) {
        state = LED_STATE_OFF;
        setColor(0, 0, 0);
    }
}

void led_indicator_trigger(bool blocked) {
    if (blocked) {
        setColor(255, 0, 0);   // RED
        state = LED_STATE_RED;
    } else {
        setColor(0, 255, 0);   // GREEN
        state = LED_STATE_GREEN;
    }
    ledTimerStart = millis();
}

