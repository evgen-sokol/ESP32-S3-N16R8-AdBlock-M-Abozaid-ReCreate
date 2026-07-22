#pragma once
// Copy this file to secrets.h and fill in your WiFi credentials.
// secrets.h is gitignored so your credentials never get committed.
static const char* WIFI_SSID = "SSID";
static const char* WIFI_PASS = "PASSWORD";

// Hardcoded static IP (fallback if web config fails)
#define HARDCODED_IP       IPAddress(19, 33, 0, 200)
#define HARDCODED_GW       IPAddress(19, 33, 0, 1)
#define HARDCODED_MASK     IPAddress(255, 255, 255, 0)
#define HARDCODED_DNS      IPAddress(8, 8, 8, 8)
