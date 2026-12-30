/* vi: set sw=4 ts=4:
 *
 * The paths of the EST and the HTTP listener of xca-server (BTD-357).
 *
 * Nothing else answers there: a path is checked against the list before the
 * library routes it, and get() and post() are the only ways to a handler, so none
 * can be reached that is not in the list. The operations of /v1 can not get here:
 * installRoutes() (routes.h) takes a RestServer only. That matters because of
 * the API keys, which would go over plain HTTP in clear.
 *
 * The answers without a handler have no body, need no database and write no
 * audit entry, otherwise anybody could fill the log:
 *   404  a path that is not in the list
 *   405  another method of a path in the list, with Allow
 *   503  a request that waited longer than limits.job_timeout_s for its share
 *        of the workers (connections.h), with Retry-After
 */

#ifndef __XCA_SERVER_PUBLIC_PATHS_H
#define __XCA_SERVER_PUBLIC_PATHS_H

#include <memory>
#include <regex>
#include <string>
#include <vector>

#include <httplib.h>

namespace xcaserver {

class EstServer;
class HttpServer;

class PublicPaths
{
	class Path
	{
	  public:
		std::string method{};
		std::regex pattern{};
	};
	/* complete before the server listens, only read afterwards */
	using List = std::vector<Path>;

	httplib::Server &server;
	std::shared_ptr<List> list{ std::make_shared<List>() };

	explicit PublicPaths(httplib::Server &srv);

  public:
	explicit PublicPaths(EstServer &srv);
	explicit PublicPaths(HttpServer &srv);

	/* A handler for GET (also HEAD) or POST. pattern: a regular expression
	 * for the whole path */
	void get(const std::string &pattern, httplib::Server::Handler h);
	void post(const std::string &pattern, httplib::Server::Handler h);
};

}

#endif
