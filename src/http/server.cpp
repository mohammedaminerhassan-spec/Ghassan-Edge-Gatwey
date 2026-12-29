// Optional, loopback-only HTTP/1.1 frontend. The TCP relay remains independent.
#include "settings.hpp"
#include <utility>
#include <boost/asio.hpp>
#include <boost/beast.hpp>
#include <boost/beast/http.hpp>
#include <chrono>
#include <csignal>
#include <iostream>
#include <memory>
#include <string>

namespace net=boost::asio;
namespace beast=boost::beast;
namespace http=beast::http;
using tcp=net::ip::tcp;
using namespace std::chrono_literals;
using Request=http::request<http::string_body>;
using Response=http::response<http::string_body>;

namespace {
constexpr std::uint64_t body_limit=256*1024;
constexpr unsigned header_limit=8192;

struct StaticReply {
    std::string wire;
    size_t head;
    StaticReply(const std::string& body,const std::string& type) {
        wire="HTTP/1.1 200 OK\r\nContent-Type: "+type+
             "\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nContent-Length: "+
             std::to_string(body.size())+"\r\n\r\n";
        head=wire.size();
        wire+=body;
    }
};

struct Server {
    Site config;
    StaticReply index,health;
    int clients=0;
    explicit Server(Site s):config(std::move(s)),
        index(config.page,"text/html; charset=utf-8"),health(config.health,"application/json") {
        std::string{}.swap(config.page);
    }
};

// Each downstream connection owns at most one origin connection. Never
// share credentials, retry writes or use an authority supplied by a client.
class Origin {
    beast::tcp_stream stream;
    beast::flat_buffer buffer{16384};
    const Site& config;
public:
    Origin(net::any_io_executor ex,const Site& settings):stream(ex),config(settings) {}

    net::awaitable<Response> fetch(Request request) {
        stream.expires_after(5s);
        if (!stream.socket().is_open()) {
            co_await stream.async_connect(tcp::endpoint(net::ip::address_v4::loopback(),config.upstream),
                                          net::use_awaitable);
            stream.socket().set_option(tcp::no_delay(true));
        }
        Request outgoing{request.method(),request.target(),11};
        outgoing.set(http::field::host,config.host);
        for (const auto& h:request) {
            switch(h.name()) {
            case http::field::authorization: case http::field::content_type:
            case http::field::accept: case http::field::accept_language:
            case http::field::user_agent: case http::field::if_none_match:
                outgoing.insert(h.name(),h.value());
                break;
            default:
                if (beast::iequals(h.name_string(),"Idempotency-Key") ||
                    beast::iequals(h.name_string(),"X-App-Version") ||
                    beast::iequals(h.name_string(),"X-Platform"))
                    outgoing.insert(h.name_string(),h.value());
            }
        }
        outgoing.body()=std::move(request.body());
        outgoing.prepare_payload();
        co_await http::async_write(stream,outgoing,net::use_awaitable);
        http::response_parser<http::string_body> parser;
        parser.header_limit(header_limit);
        parser.body_limit(body_limit);
        co_await http::async_read(stream,buffer,parser,net::use_awaitable);
        if (parser.get().result_int()<200 || buffer.size())
            throw std::runtime_error("unexpected origin response");
        auto upstream=parser.release();
        if (!upstream.keep_alive()) {
            beast::error_code ignored;
            stream.socket().close(ignored);
        }
        Response reply{upstream.result(),11};
        for (auto field:{http::field::content_type,http::field::content_encoding,
                         http::field::etag,http::field::www_authenticate,http::field::retry_after}) {
            if (auto it=upstream.find(field);it!=upstream.end()) reply.set(field,it->value());
        }
        reply.set(http::field::cache_control,"private, no-store");
        reply.body()=std::move(upstream.body());
        if (reply.result_int()!=204 && reply.result_int()!=304) reply.prepare_payload();
        co_return reply;
    }
};

net::awaitable<void> reject(beast::tcp_stream& stream,http::status status) {
    http::response<http::empty_body> res{status,11};
    res.keep_alive(false);
    res.content_length(0);
    stream.expires_after(2s);
    co_await http::async_write(stream,res,net::use_awaitable);
}

net::awaitable<void> serve(tcp::socket socket,Server& server) {
    const auto& cfg=server.config;
    socket.set_option(tcp::no_delay(true));
    beast::tcp_stream stream(std::move(socket));
    beast::flat_buffer buffer(16384);
    std::unique_ptr<Origin> origin;
    for (;;) {
        http::request_parser<http::string_body> parser;
        parser.body_limit(body_limit);
        parser.header_limit(header_limit);
        stream.expires_after(10s);
        beast::error_code ec;
        co_await http::async_read_header(stream,buffer,parser,net::redirect_error(net::use_awaitable,ec));
        if (ec==http::error::end_of_stream || ec==beast::error::timeout) co_return;
        if (ec) {
            co_await reject(stream,ec==http::error::body_limit ? http::status::payload_too_large :
                            http::status::bad_request);
            co_return;
        }
        const auto& req=parser.get();
        auto connection=req[http::field::connection];
        if (req.version()!=11 || req.count(http::field::host)!=1 ||
            !beast::iequals(req[http::field::host],cfg.host) ||
            req.count(http::field::content_length)>1 || req.count(http::field::authorization)>1 ||
            req.count(http::field::connection)>1 ||
            (!connection.empty() && !beast::iequals(connection,"close") &&
             !beast::iequals(connection,"keep-alive")) ||
            req.count(http::field::transfer_encoding) || req.count(http::field::upgrade) ||
            req.count(http::field::expect) || req.count(http::field::content_encoding)) {
            co_await reject(stream,http::status::bad_request);
            co_return;
        }
        auto path=req.target();
        const bool keep=req.keep_alive();
        if ((path=="/" || path=="/healthz") && parser.is_done() &&
            (req.method()==http::verb::get || req.method()==http::verb::head)) {
            const auto& page=path=="/" ? server.index : server.health;
            auto length=req.method()==http::verb::head ? page.head : page.wire.size();
            co_await net::async_write(stream,net::buffer(page.wire.data(),length),net::use_awaitable);
            if (!keep) co_return;
            continue;
        }
        if (path.size()<5 || path.substr(0,5)!="/api/" || path.find('#')!=beast::string_view::npos ||
            path.find('\\')!=beast::string_view::npos || path.find('%')<path.find('?') ||
            path.substr(0,path.find('?')).find("/..")!=beast::string_view::npos) {
            co_await reject(stream,http::status::not_found);
            co_return;
        }
        if (req.method()!=http::verb::get && req.method()!=http::verb::post &&
            req.method()!=http::verb::put && req.method()!=http::verb::patch &&
            req.method()!=http::verb::delete_) {
            co_await reject(stream,http::status::method_not_allowed);
            co_return;
        }
        if (!parser.is_done())
            co_await http::async_read(stream,buffer,parser,net::use_awaitable);
        if (!origin) origin=std::make_unique<Origin>(stream.get_executor(),cfg);
        Response reply;
        bool failed=false;
        try {
            reply=co_await origin->fetch(parser.release());
        } catch (const std::exception&) { failed=true; }
        if (failed) {
            co_await reject(stream,http::status::bad_gateway);
            co_return;
        }
        reply.keep_alive(keep);
        stream.expires_after(10s);
        co_await http::async_write(stream,reply,net::use_awaitable);
        if (!keep) co_return;
    }
}

net::awaitable<void> listen_local(net::io_context& io,Server& server) {
    tcp::acceptor listener(io,{net::ip::address_v4::loopback(),server.config.port});
    net::steady_timer pause(io);
    for (;;) {
        beast::error_code ec;
        auto sock=co_await listener.async_accept(net::redirect_error(net::use_awaitable,ec));
        if (ec) {
            pause.expires_after(100ms);
            co_await pause.async_wait(net::use_awaitable);
            continue;
        }
        if (server.clients>=server.config.max_clients) continue;
        ++server.clients;
        net::co_spawn(io,serve(std::move(sock),server),[&server](std::exception_ptr) {
            --server.clients;
        });
    }
}
} // namespace

int main(int argc,char** argv) try {
    if (argc!=2) throw std::runtime_error("usage: ghassan-http config/site.json");
    std::signal(SIGPIPE,SIG_IGN);
    Server server(Site::load(argv[1]));
    net::io_context io(1);
    net::signal_set stop(io,SIGINT,SIGTERM);
    stop.async_wait([&](auto,int){io.stop();});
    net::co_spawn(io,listen_local(io,server),[](std::exception_ptr error) {
        if (error) std::rethrow_exception(error);
    });
    io.run();
} catch (const std::exception& ex) {
    std::cerr<<ex.what()<<'\n';
    return 1;
}
