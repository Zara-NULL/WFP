#include "wfp/config.hpp"

#include <fstream>
#include <regex>
#include <sstream>
#include <stdexcept>

namespace wfp {

namespace {

std::string read_file_text(const std::string& path) {
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs) {
        throw std::runtime_error("Failed to open file: " + path);
    }
    std::ostringstream oss;
    oss << ifs.rdbuf();
    return oss.str();
}

} // namespace

ServerKeyConfig ServerKeyConfig::generate() {
    ServerKeyConfig cfg;
    csprng_bytes(cfg.service_key.bytes.data(), cfg.service_key.bytes.size());
    return cfg;
}

ServerKeyConfig ServerKeyConfig::load(const std::string& path) {
    std::string text = read_file_text(path);
    std::smatch m;
    std::regex re(R"re("service_key"\s*:\s*"([0-9a-fA-F]{64})")re");
    if (!std::regex_search(text, m, re)) {
        throw std::runtime_error("Missing or invalid service_key in " + path);
    }
    ServerKeyConfig cfg;
    if (!from_hex(m[1].str(), cfg.service_key.bytes.data(), 32)) {
        throw std::runtime_error("Invalid hex service_key in " + path);
    }
    return cfg;
}

bool ServerKeyConfig::save(const std::string& path) const {
    std::ofstream ofs(path, std::ios::binary | std::ios::trunc);
    if (!ofs) return false;
    ofs << "{\n  \"service_key\": \"" << to_hex(service_key.bytes.data(), 32) << "\"\n}\n";
    return ofs.good();
}

ClientDerivConfig ClientDerivConfig::issue_for(const ServerKeyConfig& srv, uint64_t client_id) {
    ClientDerivConfig c;
    c.client_id = client_id;
    c.deriv_array = issue_deriv_array(srv.service_key, client_id);
    return c;
}

ClientDerivConfig ClientDerivConfig::load(const std::string& path) {
    std::string text = read_file_text(path);
    ClientDerivConfig cfg;

    std::smatch m_id;
    std::regex re_id(R"re("client_id"\s*:\s*([0-9]+))re");
    if (std::regex_search(text, m_id, re_id)) {
        cfg.client_id = std::stoull(m_id[1].str());
    }

    std::smatch m_arr;
    std::regex re_arr(
        R"re("deriv_array"\s*:\s*\[\s*"([0-9a-fA-F]{16})"\s*,\s*"([0-9a-fA-F]{16})"\s*,\s*"([0-9a-fA-F]{16})"\s*,\s*"([0-9a-fA-F]{16})"\s*\])re");
    if (!std::regex_search(text, m_arr, re_arr)) {
        throw std::runtime_error("Missing or invalid deriv_array in " + path);
    }
    for (size_t i = 0; i < 4; ++i) {
        cfg.deriv_array[i] = std::stoull(m_arr[1 + i].str(), nullptr, 16);
    }
    return cfg;
}

bool ClientDerivConfig::save(const std::string& path) const {
    std::ofstream ofs(path, std::ios::binary | std::ios::trunc);
    if (!ofs) return false;
    auto hex_u64 = [](uint64_t v) {
        char buf[17];
        std::snprintf(buf, sizeof(buf), "%016llx", static_cast<unsigned long long>(v));
        return std::string(buf);
    };
    ofs << "{\n"
        << "  \"client_id\": " << client_id << ",\n"
        << "  \"deriv_array\": [\n"
        << "    \"" << hex_u64(deriv_array[0]) << "\",\n"
        << "    \"" << hex_u64(deriv_array[1]) << "\",\n"
        << "    \"" << hex_u64(deriv_array[2]) << "\",\n"
        << "    \"" << hex_u64(deriv_array[3]) << "\"\n"
        << "  ]\n"
        << "}\n";
    return ofs.good();
}

} // namespace wfp
