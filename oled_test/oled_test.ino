#include <Wire.h>
#include <Adafruit_GFX.h>
#include <Adafruit_SSD1306.h>

#define SDA_PIN 21
#define SCL_PIN 22

Adafruit_SSD1306 display(128, 64, &Wire, -1);

void setup() {
  Serial.begin(115200);

  Wire.begin(SDA_PIN, SCL_PIN);
  Wire.setClock(100000);

  if (!display.begin(SSD1306_SWITCHCAPVCC, 0x3C)) {
    Serial.println("OLED tidak terdeteksi");
    while (true) {
      delay(1000);
    }
  }

  display.clearDisplay();
  display.setTextColor(SSD1306_WHITE);
  display.setTextSize(1);
  display.setCursor(0, 0);
  display.println("OLED TEST");
  display.println("USB POWER");
  display.println("I2C 100kHz");
  display.println("STABLE MODE");
  display.display();
}

void loop() {
  static int counter = 0;

  display.fillRect(0, 40, 128, 20, SSD1306_BLACK);
  display.setCursor(0, 40);
  display.print("Count: ");
  display.println(counter++);
  display.display();

  delay(500);
}
