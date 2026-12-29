#include "settings.hpp"
#include <simdjson.h>
#include <yyjson.h>
#include <cstdlib>
#include <fstream>
#include <memory>
#include <set>
#include <stdexcept>
#include <string_view>

namespace {
// Configuration is loaded once, before binding. No per-request JSON parsing.
std::string read_file(const std::string& path,std::streamoff limit) {
    std::ifstream in(path,std::ios::binary|std::ios::ate);
    std::streamoff n=in.tellg();
    if (n<=0 || n>limit) throw std::runtime_error("missing, empty or oversized file: "+path);
    std::string data(static_cast<size_t>(n),'\0');
    if (!in.seekg(0).read(data.data(),n)) throw std::runtime_error("incomplete file");
    return data;
}

std::string health_json(const std::string& host) {
    std::unique_ptr<yyjson_mut_doc,decltype(&yyjson_mut_doc_free)> doc(
        yyjson_mut_doc_new(nullptr),yyjson_mut_doc_free);
    if (!doc) throw std::bad_alloc();
    auto* obj=yyjson_mut_obj(doc.get());
    if (!obj || !yyjson_mut_obj_add_str(doc.get(),obj,"host",host.c_str()) ||
        !yyjson_mut_obj_add_str(doc.get(),obj,"status","up"))
        throw std::bad_alloc();
    yyjson_mut_doc_set_root(doc.get(),obj);
    size_t length=0;
    std::unique_ptr<char,decltype(&std::free)> text(yyjson_mut_write(doc.get(),0,&length),std::free);
    if (!text) throw std::bad_alloc();
    return std::string(text.get(),length);
}
}

Site Site::load(const char* file) {
    auto data=read_file(file,16384);
    simdjson::dom::parser parser;
    auto cfg=parser.parse(data).get_object().value();
    std::set<std::string_view> keys{"listen_port","origin_port","max_clients","host","index_file"};
    for (auto field:cfg)
        if (!keys.erase(field.key)) throw std::runtime_error("unknown or repeated site field");
    if (!keys.empty()) throw std::runtime_error("missing site field");
    auto number=[&](const char* key,int max){
        auto v=cfg[key].get_uint64().value();
        if (!v || v>static_cast<unsigned>(max)) throw std::runtime_error("invalid site number");
        return static_cast<int>(v);
    };
    Site site{};
    site.port=number("listen_port",65535);
    site.upstream=number("origin_port",65535);
    site.max_clients=number("max_clients",1024);
    site.host=std::string(cfg["host"].get_string().value());
    auto path=std::string(cfg["index_file"].get_string().value());
    if (site.port==site.upstream || path.find('\0')!=std::string::npos || site.host.empty() ||
        site.host.size()>253 ||
        site.host.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789.-")!=std::string::npos)
        throw std::runtime_error("invalid host, path or recursive route");
    site.page=read_file(path,2*1024*1024);
    site.health=health_json(site.host);
    return site;
}
