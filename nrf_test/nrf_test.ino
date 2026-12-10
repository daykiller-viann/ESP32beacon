#include <SPI.h>
#include <RF24.h>

#define CE 16
#define CSN 2

RF24 radio(CE, CSN);

void setup() {
  Serial.begin(115200);
  Serial.println("=== NRF24 TEST ===");
  
  SPI.begin(14, 17, 13, CSN);
  delay(100);
  
  if(radio.begin()) {
    Serial.println("[OK] NRF24 TERDETEKSI!");
    Serial.println("Hardware SEHAT");
  } else {
    Serial.println("[FAIL] NRF24 TIDAK TERDETEKSI");
    Serial.println("Kemungkinan:");
    Serial.println("- Kabel CE/CSN salah");
    Serial.println("- NRF24 rusak");
    Serial.println("- VCC tidak dapat 3.3V");
  }
}

void loop() {
  delay(1000);
}
