/* vi: set sw=4 ts=4:
 *
 * The paths of the EST and the HTTP listener (BTD-357), see public_paths.h.
 */

#include "public_paths.h"

#include "connections.h"

namespace xcaserver {

PublicPaths::PublicPaths(EstServer &srv)
	: PublicPaths(static_cast<httplib::Server &>(srv))
{
}

PublicPaths::PublicPaths(HttpServer &srv)
	: PublicPaths(static_cast<httplib::Server &>(srv))
{
}

PublicPaths::PublicPaths(httplib::Server &srv) : server(srv)
{
	std::shared_ptr<const List> paths = list;
	server.set_pre_routing_handler([paths](const httplib::Request &req,
					httplib::Response &res) {
		const auto handled = httplib::Server::HandlerResponse::Handled;
		if (ListenerServer::waitedTooLong()) {
			res.set_header("Retry-After", "1");
			res.status = 503;
			return handled;
		}
		std::string allow;
		for (const Path &p : *paths) {
			if (!std::regex_match(req.path, p.pattern))
				continue;
			if (req.method == p.method ||
			    (req.method == "HEAD" && p.method == "GET"))
				return httplib::Server::HandlerResponse::
								Unhandled;
			allow += (allow.empty() ? "" : ", ") + p.method +
				(p.method == "GET" ? ", HEAD" : "");
		}
		if (!allow.empty())
			res.set_header("Allow", allow);
		res.status = allow.empty() ? 404 : 405;
		return handled;
	});
}

void PublicPaths::get(const std::string &pattern, httplib::Server::Handler h)
{
	list->push_back({ "GET", std::regex(pattern) });
	server.Get(pattern, std::move(h));
}

void PublicPaths::post(const std::string &pattern, httplib::Server::Handler h)
{
	list->push_back({ "POST", std::regex(pattern) });
	server.Post(pattern, std::move(h));
}

}
