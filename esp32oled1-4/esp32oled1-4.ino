#include <Wire.h>
#include <Adafruit_GFX.h>
#include <Adafruit_SSD1306.h>
#include <WiFi.h>
#include <esp_wifi.h>
#include <SPI.h>
#include <RF24.h>
#include <WebServer.h>

#ifdef ESP32
#include <IRrecv.h>
#include <IRsend.h>
#include <IRutils.h>
#endif

// ===== DISPLAY CONFIG =====
#define SCREEN_WIDTH 128
#define SCREEN_HEIGHT 64
#define OLED_RESET -1
#define SCREEN_ADDRESS 0x3C
#define SDA_PIN 21
#define SCL_PIN 22
Adafruit_SSD1306 display(SCREEN_WIDTH, SCREEN_HEIGHT, &Wire, OLED_RESET);

#define STATUS_BAR_Y 0
#define SEPARATOR_Y  10
#define MENU_START   14
#define PAD_LEFT     6

// ===== BUTTONS =====
#define BTN_UP 27
#define BTN_DOWN 26
#define BTN_BACK 33
#define BTN_SELECT 32
#define LED_PIN 2

// ===== NRF24L01 (PEMACANR UTAMA) =====
#define NRF_CE 16
#define NRF_CSN 2
RF24 radio(NRF_CE, NRF_CSN);
bool nrfConnected = false;

// ===== BATTERY =====
#define BATT_PIN 34
#define BATT_DIV_FACTOR 2.0
#define BATT_CAL 1.0

// ===== IR =====
#define IR_RECV_PIN 35
#define IR_SEND_PIN 12
#ifdef ESP32
IRrecv irrecv(IR_RECV_PIN);
IRsend irsend(IR_SEND_PIN);
#endif
bool irConnected = false;
String lastIrFile = "";
uint32_t irPacketCount = 0;

// ===== WIFI SCANNER =====
int scanCount = 0, scanIndex = 0;

// ===== STATE =====
bool isNrfTxTest = false;
bool isSniffing = false;
bool isIrSniffing = false;
uint32_t probeCount = 0;

unsigned long prev_nrf = 0;
unsigned long prev_led = 0;
unsigned long prev_flush = 0;
int led_step = 0;

WiFiServer cliServer(2323);
WiFiClient cliClient;
WebServer webServer(80);

// ===== MENU SYSTEM =====
enum MenuState { 
  MAIN_MENU, NRF_TEST, WIFI_SCAN, SCAN_RESULTS, IR_CLONE, SYSTEM_INFO 
};

MenuState currentMenu = MAIN_MENU;
int menuIndex = 0, menuOffset = 0;
const int maxMenuItems = 5, VISIBLE_ITEMS = 4;
String menuItems[] = {
  "NRF24L01 Test",
  "WiFi Scanner",
  "IR Clone",
  "System Info",
  "About"
};

unsigned long lastOledDraw = 0;
bool needsRedraw = true;

void printOut(String m) { Serial.print(m); if(cliClient && cliClient.connected()) cliClient.print(m); }
void printlnOut(String m) { Serial.println(m); if(cliClient && cliClient.connected()) cliClient.println(m); }

// ===== BATTERY FUNCTIONS =====
float battVoltage() {
  analogSetAttenuation(ADC_11db); 
  return (analogRead(BATT_PIN) / 4095.0) * 3.3 * BATT_DIV_FACTOR * BATT_CAL;
}

int battPercent(float v) {
  if(v >= 4.15) return 100; if(v <= 3.40) return 0;
  static const float vs[] = {4.15, 4.05, 3.95, 3.85, 3.75, 3.65, 3.55, 3.45, 3.40};
  static const int ps[] = {95, 85, 72, 55, 35, 20, 10, 4, 0};
  for(int i=0; i<8; i++) if(v <= vs[i] && v >= vs[i+1]) return map((int)(v*100), (int)(vs[i+1]*100), (int)(vs[i]*100), ps[i+1], ps[i]);
  return 0;
}

// ===== IR FUNCTIONS =====
void initIR() { 
#ifdef ESP32
  irrecv.enableIRIn(); irsend.begin(); 
#endif
  irConnected = true; printlnOut("[OK] IR ready"); 
}

void irSniffLoop() {
  if(!isIrSniffing || !irConnected) return;
#ifdef ESP32
  decode_results irResults;
  if(irrecv.decode(&irResults)) {
    String irData = resultToHexidecimal(&irResults);
    Serial.println("[IR] Captured: " + irData);
    lastIrFile = irData; irPacketCount++;
    irrecv.resume();
  }
#endif
}

void replayIr(String irData) {
  if(!irConnected || irData.length() == 0) return;
#ifdef ESP32
  uint64_t code = strtoull(irData.c_str(), NULL, 16);
  irsend.sendNEC(code, 32); delay(100); irsend.sendNEC(code, 32); delay(100); irsend.sendNEC(code, 32);
  Serial.println("[IR] Replay sent");
#endif
}

// ===== DISPLAY FUNCTIONS =====
void drawStatusBar() {
  float v = battVoltage(); int pct = battPercent(v);
  char sb[32]; sprintf(sb, "NRF:%s IR:%s %.1fV %d%%", 
    nrfConnected?"OK":"NO", irConnected?"OK":"NO", v, pct);
  display.setTextSize(1); display.setTextColor(SSD1306_WHITE);
  display.setCursor(0, STATUS_BAR_Y); display.println(sb);
  display.drawLine(0, SEPARATOR_Y, 128, SEPARATOR_Y, SSD1306_WHITE);
}

void showMainMenu() {
  static int li = -1, lo = -1; if(menuIndex == li && menuOffset == lo) return; li = menuIndex; lo = menuOffset;
  display.clearDisplay(); drawStatusBar();
  int h = VISIBLE_ITEMS * 10 + 10; display.fillRect(0, MENU_START - 2, 128, h, SSD1306_BLACK);
  for(int i=0; i<VISIBLE_ITEMS; i++) {
    int a = menuOffset + i; if(a >= maxMenuItems) break;
    display.setCursor(PAD_LEFT, MENU_START + i * 10);
    display.print(a == menuIndex ? "> " : "  "); display.println(menuItems[a]);
  }
  display.display();
}

void showNrfTest() {
  display.clearDisplay(); drawStatusBar();
  display.setCursor(PAD_LEFT, MENU_START);
  display.println("NRF24L01 Test");
  display.printf("Status: %s\n", nrfConnected ? "CONNECTED" : "NOT FOUND");
  display.printf("Mode: %s\n", isNrfTxTest ? "TX TEST" : "IDLE");
  display.println("Press SELECT to test");
  display.display();
}

void showWifiScan() {
  display.clearDisplay(); drawStatusBar();
  display.setCursor(PAD_LEFT, MENU_START);
  display.println("WiFi Scanner");
  display.printf("Networks: %d\n", scanCount);
  display.println("Press SELECT to scan");
  display.display();
}

void showScanResults() {
  display.clearDisplay(); drawStatusBar();
  int m = 3, s = max(0, scanIndex - 1);
  if(scanIndex == 0) s = 0;
  if(scanIndex >= scanCount - 1) s = max(0, scanCount - m);
  
  for(int i=s; i<min(scanCount, s + m); i++) {
    String ssid = WiFi.SSID(i);
    if(ssid.length() > 12) ssid = ssid.substring(0, 12) + "..";
    display.setCursor(PAD_LEFT, MENU_START + (i - s) * 16);
    display.printf("%s%d. %-12s %ddBm\n", 
      i == scanIndex ? "> " : "  ", i + 1, ssid.c_str(), WiFi.RSSI(i));
  }
  display.display();
}

void showIrClone() {
  display.clearDisplay(); drawStatusBar();
  display.setCursor(PAD_LEFT, MENU_START);
  display.println("IR Clone");
  display.printf("Status: %s\n", isIrSniffing ? "SNIFFING" : "IDLE");
  display.printf("Captured: %lu\n", irPacketCount);
  if(lastIrFile.length() > 0) {
    display.printf("Last: %s\n", lastIrFile.substring(0, 10).c_str());
  }
  display.println("SELECT: Sniff/Replay");
  display.display();
}

void showSystemInfo() {
  display.clearDisplay(); drawStatusBar();
  display.setCursor(PAD_LEFT, MENU_START);
  display.printf("Heap: %d KB\n", ESP.getFreeHeap()/1024);
  display.printf("Batt: %.2fV %d%%\n", battVoltage(), battPercent(battVoltage()));
  display.printf("NRF: %s\n", nrfConnected ? "OK" : "NO");
  display.printf("IR: %s\n", irConnected ? "OK" : "NO");
  display.display();
}

// ===== BUTTON HANDLER =====
void handleButton(int b) {
  switch(currentMenu) {
    case MAIN_MENU:
      if(b == 0) {
        menuIndex = (menuIndex == 0) ? maxMenuItems - 1 : menuIndex - 1;
        if(menuIndex < menuOffset) menuOffset = menuIndex;
        needsRedraw = true;
      }
      else if(b == 1) {
        menuIndex = (menuIndex == maxMenuItems - 1) ? 0 : menuIndex + 1;
        if(menuIndex >= menuOffset + VISIBLE_ITEMS) menuOffset = menuIndex - VISIBLE_ITEMS + 1;
        needsRedraw = true;
      }
      else if(b == 3) {
        switch(menuIndex) {
          case 0: currentMenu = NRF_TEST; break;
          case 1: currentMenu = WIFI_SCAN; break;
          case 2: currentMenu = IR_CLONE; break;
          case 3: currentMenu = SYSTEM_INFO; break;
        }
        needsRedraw = true;
      }
      break;

    case NRF_TEST:
      if(b == 3) {
        if(nrfConnected) {
          isNrfTxTest = !isNrfTxTest;
          if(isNrfTxTest) {
            Serial.println("[NRF] TX Test started");
          } else {
            Serial.println("[NRF] TX Test stopped");
          }
        }
        needsRedraw = true;
      }
      else if(b == 2) {
        currentMenu = MAIN_MENU;
        needsRedraw = true;
      }
      break;

    case WIFI_SCAN:
      if(b == 3) {
        performWifiScan();
      }
      else if(b == 2) {
        currentMenu = MAIN_MENU;
        needsRedraw = true;
      }
      break;

    case SCAN_RESULTS:
      if(b == 0) {
        if(scanIndex > 0) { scanIndex--; needsRedraw = true; }
      }
      else if(b == 1) {
        if(scanIndex < scanCount - 1) { scanIndex++; needsRedraw = true; }
      }
      else if(b == 2) {
        currentMenu = WIFI_SCAN;
        needsRedraw = true;
      }
      break;

    case IR_CLONE:
      if(b == 3) {
        if(isIrSniffing) {
          // Replay last captured
          if(lastIrFile.length() > 0) {
            replayIr(lastIrFile);
          }
        } else {
          // Start sniffing
          isIrSniffing = true;
          Serial.println("[IR] Sniffing started");
        }
        needsRedraw = true;
      }
      else if(b == 2) {
        isIrSniffing = false;
        currentMenu = MAIN_MENU;
        needsRedraw = true;
      }
      break;

    case SYSTEM_INFO:
      if(b == 2) {
        currentMenu = MAIN_MENU;
        needsRedraw = true;
      }
      break;
  }
}

void performWifiScan() {
  display.clearDisplay(); drawStatusBar();
  display.setCursor(0, MENU_START + 8);
  display.println("Scanning...");
  display.display();
  
  WiFi.disconnect();
  scanCount = WiFi.scanNetworks();
  scanIndex = 0;
  
  Serial.printf("[SCAN] Found %d networks\n", scanCount);
  
  if(scanCount == 0) {
    delay(1200);
    currentMenu = WIFI_SCAN;
    needsRedraw = true;
  } else {
    currentMenu = SCAN_RESULTS;
    needsRedraw = true;
  }
}

// ===== WEB SERVER =====
void handleRoot() {
  String h = "<html><body style='background:#0d0d0d;color:#0f0;font-family:monospace;'>";
  h += "<h2>DayKiller Control Panel</h2>";
  h += "<p>NRF24L01: " + String(nrfConnected ? "Connected" : "Not Found") + "</p>";
  h += "<p>IR: " + String(irConnected ? "Ready" : "Not Ready") + "</p>";
  h += "<p>WiFi Networks: " + String(scanCount) + "</p>";
  h += "<a href='/scan'>Scan WiFi</a><br>";
  h += "<a href='/nrf'>Test NRF</a><br>";
  h += "</body></html>";
  webServer.send(200, "text/html", h);
}

void handleScan() {
  performWifiScan();
  webServer.send(302, "", "/");
}

void handleNrf() {
  if(nrfConnected) {
    isNrfTxTest = !isNrfTxTest;
    Serial.println(isNrfTxTest ? "[WEB] NRF TX Test ON" : "[WEB] NRF TX Test OFF");
  }
  webServer.send(302, "", "/");
}

// ===== SETUP =====
void setup() {
  Serial.begin(115200);
  delay(500);
  printlnOut("=== DayKiller v12.0 ===");
  
  Wire.begin(SDA_PIN, SCL_PIN);
  Wire.setClock(100000);
  
  if(!display.begin(SSD1306_SWITCHCAPVCC, SCREEN_ADDRESS)) {
    printlnOut("OLED failed!");
    for(;;) delay(1000);
  }
  display.setTextSize(1);
  display.setTextColor(SSD1306_WHITE);
  display.clearDisplay();
  display.setCursor(0, 0);
  display.println("Booting...");
  display.display();

  pinMode(BTN_UP, INPUT_PULLUP);
  pinMode(BTN_DOWN, INPUT_PULLUP);
  pinMode(BTN_BACK, INPUT_PULLUP);
  pinMode(BTN_SELECT, INPUT_PULLUP);
  pinMode(LED_PIN, OUTPUT);
  digitalWrite(LED_PIN, LOW);

  // Init NRF24L01
  bool ok = false;
  for(int r=0; r<3 && !ok; r++) ok = radio.begin();
  if(ok) {
    nrfConnected = true;
    radio.setAutoAck(false);
    radio.setDataRate(RF24_2MBPS);
    radio.setPALevel(RF24_PA_MAX);
    radio.openWritingPipe(0xE8E8F0F0E1LL);
    printlnOut("[OK] NRF24L01 Connected");
  } else {
    printlnOut("[!] NRF24L01 Failed");
  }
  display.setCursor(0, 10);
  display.print("NRF: ");
  display.println(nrfConnected ? "OK" : "NO");
  display.display();

  // Init IR
  initIR();
  display.setCursor(0, 20);
  display.print("IR: ");
  display.println(irConnected ? "OK" : "NO");
  display.display();

  // Init WiFi
  WiFi.mode(WIFI_AP_STA);
  WiFi.softAP("DayKiller", "daykill3r");
  
  cliServer.begin();
  webServer.on("/", handleRoot);
  webServer.on("/scan", handleScan);
  webServer.on("/nrf", handleNrf);
  webServer.begin();
  
  printlnOut("[OK] Setup complete");
  needsRedraw = true;
}

// ===== LOOP =====
void loop() {
  int reading[4] = {digitalRead(BTN_UP), digitalRead(BTN_DOWN), digitalRead(BTN_BACK), digitalRead(BTN_SELECT)};
  static int lastReading[4] = {HIGH, HIGH, HIGH, HIGH};
  static int buttonState[4] = {HIGH, HIGH, HIGH, HIGH};
  static unsigned long lastDebounceTime[4] = {0, 0, 0, 0};
  
  for(int i=0; i<4; i++) {
    if(reading[i] != lastReading[i]) lastDebounceTime[i] = millis();
    if((millis() - lastDebounceTime[i]) > 50) {
      if(reading[i] != buttonState[i]) {
        buttonState[i] = reading[i];
        if(buttonState[i] == LOW) handleButton(i);
      }
    }
    lastReading[i] = reading[i];
  }

  webServer.handleClient();
  unsigned long now = millis();
  
  // NRF24L01 TX Test
  if(isNrfTxTest && nrfConnected) {
    if(now - prev_nrf >= 1000) {
      const char text[] = "Test";
      bool success = radio.write(&text, sizeof(text));
      Serial.printf("[NRF] TX: %s\n", success ? "OK" : "FAIL");
      prev_nrf = now;
    }
  }
  
  // IR Sniffing
  irSniffLoop();
  
  // LED indicator
  if(isNrfTxTest) {
    digitalWrite(LED_PIN, HIGH);
  } else {
    digitalWrite(LED_PIN, LOW);
  }

  // OLED refresh
  if(needsRedraw && millis() - lastOledDraw >= 100) {
    lastOledDraw = millis();
    needsRedraw = false;
    switch(currentMenu) {
      case MAIN_MENU: showMainMenu(); break;
      case NRF_TEST: showNrfTest(); break;
      case WIFI_SCAN: showWifiScan(); break;
      case SCAN_RESULTS: showScanResults(); break;
      case IR_CLONE: showIrClone(); break;
      case SYSTEM_INFO: showSystemInfo(); break;
    }
  }
  
  delay(10);
}
