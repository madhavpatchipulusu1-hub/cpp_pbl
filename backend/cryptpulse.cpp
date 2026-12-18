#include <algorithm>
#include <array>
#include <cctype>
#include <cmath>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <memory>
#include <random>
#include <sstream>
#include <string>
#include <vector>

static std::string jsonEsc(const std::string& s) {
    std::ostringstream o;
    for (unsigned char c : s) {
        if (c == '"' || c == '\\') o << '\\' << c;
        else if (c == '\b') o << "\\b"; else if (c == '\f') o << "\\f"; else if (c == '\n') o << "\\n";
        else if (c == '\r') o << "\\r"; else if (c == '\t') o << "\\t";
        else if (c < 0x20) o << "\\u" << std::hex << std::setw(4) << std::setfill('0') << int(c) << std::dec;
        else o << c;
    }
    return o.str();
}
static std::string toLow(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

class PasswordAnalyzer {
    std::vector<std::string> common_;
    static std::string formatTime(double secs) {
        if (secs < 1.0) return "instant";
        if (std::isinf(secs) || secs >= 3153600000.0) return "centuries";
        const std::pair<double, const char*> u[] = {{31536000,"year"},{2592000,"month"},{86400,"day"},{3600,"hour"},{60,"minute"},{1,"second"}};
        for (const auto& p : u) if (secs >= p.first) {
            long long v = static_cast<long long>(std::round(secs / p.first));
            return std::to_string(v) + " " + p.second + (v == 1 ? "" : "s");
        }
        return "instant";
    }
    static bool hasPattern(const std::string& pw, const std::string& low) {
        for (size_t i = 2; i < pw.size(); ++i) if (pw[i] == pw[i - 1] && pw[i] == pw[i - 2]) return true;
        for (size_t i = 0; i + 3 < low.size(); ++i) {
            int d = low[i + 1] - low[i];
            if ((d == 1 || d == -1) && low[i + 2] - low[i + 1] == d && low[i + 3] - low[i + 2] == d && std::isalnum(static_cast<unsigned char>(low[i]))) return true;
        }
        for (const char* w : {"qwerty", "qwert", "asdf", "zxcv", "qazwsx", "wasd"}) if (low.find(w) != std::string::npos) return true;
        return false;
    }
public:
    PasswordAnalyzer() {
        for (const char* p : {"data/common_passwords.txt", "../data/common_passwords.txt"}) {
            std::ifstream in(p);
            if (!in) continue;
            for (std::string line; std::getline(in, line);) {
                while (!line.empty() && (line.back() == '\r' || line.back() == ' ')) line.pop_back();
                if (!line.empty()) common_.push_back(toLow(line));
            }
            std::sort(common_.begin(), common_.end());
            common_.erase(std::unique(common_.begin(), common_.end()), common_.end());
            break;
        }
    }
    std::string analyzeJson(const std::string& pw) const {
        bool hasL = false, hasU = false, hasD = false, hasS = false;
        for (unsigned char c : pw) {
            if (std::islower(c)) hasL = true; else if (std::isupper(c)) hasU = true;
            else if (std::isdigit(c)) hasD = true; else hasS = true;
        }
        int pool = (hasL ? 26 : 0) + (hasU ? 26 : 0) + (hasD ? 10 : 0) + (hasS ? 33 : 0), types = hasL + hasU + hasD + hasS;
        size_t len = pw.size();
        double entropy = (len && pool) ? len * std::log2(double(pool)) : 0.0;
        double secs = (len && pool) ? std::pow(double(pool), double(len)) / 1e10 : 0.0;
        std::string low = toLow(pw);
        bool inCommon = !pw.empty() && std::binary_search(common_.begin(), common_.end(), low), pat = hasPattern(pw, low);
        int score = static_cast<int>(std::round(std::min(75.0, entropy * 0.85))) + static_cast<int>(std::min<size_t>(15, len)) + types * 3;
        if (pat) score -= 18;
        if (len < 8) score = std::min(score, 25);
        if (inCommon) score = std::min(score, 10);
        score = std::max(0, std::min(100, score));
        const char* rating = score < 40 ? "Weak" : (score < 65 ? "Fair" : (score < 85 ? "Strong" : "Very Strong"));
        std::vector<std::string> tips;
        if (inCommon) tips.push_back("Rejected: matches a known compromised password. Choose a unique passphrase.");
        if (len < 8) tips.push_back("Below NIST SP 800-63B-4 minimum (8+ chars required even with MFA).");
        else if (len < 15) tips.push_back("Use 15+ chars for single-factor auth (8+ is acceptable only with MFA).");
        if (pat) tips.push_back("Avoid repeated characters, sequential runs, or keyboard walks.");
        if (types < 3) tips.push_back("Mix character classes or spaces to expand the entropy pool (no forced rules).");
        if (tips.empty()) tips.push_back("Meets NIST SP 800-63B-4 length and uniqueness guidance with full 64+ char support.");
        std::ostringstream o;
        o << std::fixed << std::setprecision(1) << "{\"score\":" << score << ",\"rating\":\"" << rating
          << "\",\"entropy\":" << entropy << ",\"crackTime\":\"" << formatTime(secs) << "\",\"length\":" << len
          << ",\"inCommonList\":" << (inCommon ? "true" : "false") << ",\"checks\":{\"length15\":" << (len >= 15 ? "true" : "false")
          << ",\"maxLength64\":" << (len > 0 ? "true" : "false") << ",\"notCommon\":" << (!inCommon ? "true" : "false")
          << ",\"noPatterns\":" << (!pat ? "true" : "false") << ",\"variety\":" << (types >= 3 ? "true" : "false") << "},\"feedback\":[";
        for (size_t i = 0; i < tips.size(); ++i) o << (i ? "," : "") << "\"" << jsonEsc(tips[i]) << "\"";
        return o.str() + "]}";
    }
};
class PasswordGenerator {
public:
    std::string generateJson(int len, bool up, bool lo, bool dig, bool sym, bool excl,
                             int mUp = 0, int mLo = 0, int mDig = 0, int mSym = 0) const {
        len = std::max(8, std::min(64, len));
        auto filt = [excl](const std::string& s) {
            if (!excl) return s;
            std::string r;
            for (char c : s) if (std::string("0Ol1I").find(c) == std::string::npos) r += c;
            return r;
        };
        std::vector<std::pair<std::string, int>> sets;
        if (up) sets.push_back({filt("ABCDEFGHIJKLMNOPQRSTUVWXYZ"), std::max(1, mUp)});
        if (lo) sets.push_back({filt("abcdefghijklmnopqrstuvwxyz"), std::max(1, mLo)});
        if (dig) sets.push_back({filt("0123456789"), std::max(1, mDig)});
        if (sym) sets.push_back({"!@#$%^&*()-_=+[]{}|;:,.<>?", std::max(1, mSym)});
        if (sets.empty()) return "{\"error\":\"At least one character set must be enabled.\"}";
        int reqSum = 0;
        for (const auto& p : sets) reqSum += p.second;
        if (reqSum > len) return "{\"error\":\"Minimum character counts exceed password length.\"}";
        std::string pool, pw;
        for (const auto& p : sets) pool += p.first;
        std::mt19937 rng(std::random_device{}());
        for (const auto& p : sets) {
            std::uniform_int_distribution<size_t> d(0, p.first.size() - 1);
            for (int i = 0; i < p.second; ++i) pw += p.first[d(rng)];
        }
        std::uniform_int_distribution<size_t> dist(0, pool.size() - 1);
        while (static_cast<int>(pw.size()) < len) pw += pool[dist(rng)];
        std::shuffle(pw.begin(), pw.end(), rng);
        std::ostringstream o;
        o << std::fixed << std::setprecision(1) << "{\"password\":\"" << jsonEsc(pw)
          << "\",\"length\":" << pw.size() << ",\"entropy\":" << (len * std::log2(double(pool.size()))) << "}";
        return o.str();
    }
};

static char shiftChar(char c, int shift) {
    if (!std::isalpha(static_cast<unsigned char>(c))) return c;
    char base = std::isupper(static_cast<unsigned char>(c)) ? 'A' : 'a';
    return static_cast<char>(base + ((c - base + shift) % 26 + 26) % 26);
}
class Cipher {
public:
    virtual ~Cipher() = default;
    virtual std::string encrypt(const std::string& text, const std::string& key) const = 0;
    virtual std::string decrypt(const std::string& text, const std::string& key) const = 0;
};
class CaesarCipher : public Cipher {
    static int parseKey(const std::string& k) { try { return std::stoi(k); } catch (...) { return 3; } }
public:
    std::string encrypt(const std::string& t, const std::string& k) const override {
        int s = parseKey(k); std::string out = t;
        for (char& c : out) c = shiftChar(c, s);
        return out;
    }
    std::string decrypt(const std::string& t, const std::string& k) const override { return encrypt(t, std::to_string(-parseKey(k))); }
};
class VigenereCipher : public Cipher {
    static std::string run(const std::string& t, const std::string& key, int dir) {
        std::string k;
        for (unsigned char c : key) if (std::isalpha(c)) k += static_cast<char>(std::toupper(c) - 'A');
        if (k.empty()) return t;
        std::string out = t;
        for (size_t i = 0, ki = 0; i < out.size(); ++i)
            if (std::isalpha(static_cast<unsigned char>(out[i]))) out[i] = shiftChar(out[i], dir * k[ki++ % k.size()]);
        return out;
    }
public:
    std::string encrypt(const std::string& t, const std::string& k) const override { return run(t, k, 1); }
    std::string decrypt(const std::string& t, const std::string& k) const override { return run(t, k, -1); }
};

class AtbashCipher : public Cipher {
public:
    std::string encrypt(const std::string& t, const std::string&) const override {
        std::string out = t;
        for (char& c : out) {
            if (std::isupper(static_cast<unsigned char>(c))) c = static_cast<char>('Z' - (c - 'A'));
            else if (std::islower(static_cast<unsigned char>(c))) c = static_cast<char>('z' - (c - 'a'));
        }
        return out;
    }
    std::string decrypt(const std::string& t, const std::string& k) const override { return encrypt(t, k); }
};

class RailFenceCipher : public Cipher {
    static int parseRails(const std::string& k) { try { return std::max(2, std::min(100, std::stoi(k))); } catch (...) { return 3; } }
public:
    std::string encrypt(const std::string& t, const std::string& k) const override {
        int rails = parseRails(k), r = 0, dir = 1;
        std::vector<std::string> rows(rails);
        for (char c : t) {
            rows[r] += c;
            if (r == 0) dir = 1; else if (r == rails - 1) dir = -1;
            r += dir;
        }
        std::string out;
        for (const auto& row : rows) out += row;
        return out;
    }
    std::string decrypt(const std::string& t, const std::string& k) const override {
        int rails = parseRails(k), n = static_cast<int>(t.size());
        if (n <= 1) return t;
        std::vector<int> railOf(n), cnt(rails, 0), pos(rails, 0);
        for (int i = 0, r = 0, dir = 1; i < n; ++i) {
            railOf[i] = r; ++cnt[r];
            if (r == 0) dir = 1; else if (r == rails - 1) dir = -1;
            r += dir;
        }
        for (int r = 1; r < rails; ++r) pos[r] = pos[r - 1] + cnt[r - 1];
        std::string out(n, '\0');
        for (int i = 0; i < n; ++i) out[i] = t[pos[railOf[i]]++];
        return out;
    }
};

static std::string letterFreqJson(const std::string& text) {
    std::array<int, 26> cnt{};
    int total = 0;
    for (unsigned char c : text) if (std::isalpha(c)) { ++cnt[std::toupper(c) - 'A']; ++total; }
    std::ostringstream o;
    o << std::fixed << std::setprecision(2) << "[";
    for (int i = 0; i < 26; ++i) o << (i ? "," : "") << (total ? (cnt[i] * 100.0 / total) : 0.0);
    return o.str() + "]";
}

static std::pair<int, std::string> crackCaesar(const std::string& text) {
    static const std::array<double, 26> eng = {
        8.17, 1.49, 2.78, 4.25, 12.70, 2.23, 2.02, 6.09, 6.97, 0.15, 0.77, 4.03, 2.41,
        6.75, 7.51, 1.93, 0.10, 5.99, 6.33, 9.06, 2.76, 0.98, 2.36, 0.15, 1.97, 0.07
    };
    int letters = 0;
    for (unsigned char c : text) if (std::isalpha(c)) ++letters;
    if (letters == 0) return {0, text};

    CaesarCipher cc;
    int bestS = 0;
    double bestChi = 1e18;
    std::string bestP = text;
    for (int s = 1; s < 26; ++s) {
        std::string cand = cc.decrypt(text, std::to_string(s));
        std::array<int, 26> cnt{};
        for (unsigned char c : cand) if (std::isalpha(c)) ++cnt[std::toupper(c) - 'A'];
        double chi = 0.0;
        for (int i = 0; i < 26; ++i) {
            double exp = (eng[i] / 100.0) * letters;
            double diff = cnt[i] - exp;
            chi += (diff * diff) / exp;
        }
        if (chi < bestChi) { bestChi = chi; bestS = s; bestP = cand; }
    }
    return {bestS, bestP};
}

int main(int argc, char* argv[]) {
    if (argc < 2) { std::cout << "{\"error\":\"Missing command\"}\n"; return 1; }
    std::string cmd = argv[1];
    if (cmd == "check" && argc >= 3) std::cout << PasswordAnalyzer().analyzeJson(argv[2]) << "\n";
    else if (cmd == "generate" && argc >= 8) {
        int mU = argc >= 12 ? std::stoi(argv[8]) : 0, mL = argc >= 12 ? std::stoi(argv[9]) : 0;
        int mD = argc >= 12 ? std::stoi(argv[10]) : 0, mS = argc >= 12 ? std::stoi(argv[11]) : 0;
        std::cout << PasswordGenerator().generateJson(std::stoi(argv[2]), std::stoi(argv[3]), std::stoi(argv[4]),
            std::stoi(argv[5]), std::stoi(argv[6]), std::stoi(argv[7]), mU, mL, mD, mS) << "\n";
    }
    else if (cmd == "cipher" && argc >= 6) {
        std::string algo = argv[2], mode = argv[3], key = argv[4], text = argv[5];
        std::unique_ptr<Cipher> c;
        if (algo == "caesar") c = std::make_unique<CaesarCipher>();
        else if (algo == "vigenere") c = std::make_unique<VigenereCipher>();
        else if (algo == "railfence") c = std::make_unique<RailFenceCipher>();
        else if (algo == "atbash") c = std::make_unique<AtbashCipher>();
        else { std::cout << "{\"error\":\"Unknown cipher\"}\n"; return 1; }
        std::string res = (mode == "decrypt") ? c->decrypt(text, key) : c->encrypt(text, key);
        std::cout << "{\"result\":\"" << jsonEsc(res) << "\",\"frequencies\":" << letterFreqJson(res) << "}\n";
    } else if (cmd == "crack" && argc >= 3) {
        auto res = crackCaesar(argv[2]);
        std::cout << "{\"shift\":" << res.first << ",\"plaintext\":\"" << jsonEsc(res.second) << "\",\"frequencies\":" << letterFreqJson(res.second) << "}\n";
    } else { std::cout << "{\"error\":\"Invalid arguments\"}\n"; return 1; }
    return 0;
}
