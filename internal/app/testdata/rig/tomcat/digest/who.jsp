<%-- Who Tomcat let in, and the Authorization it read (an echo the proxy
     must scrub back to the client's own response). --%><%@ page contentType="text/plain" pageEncoding="UTF-8" %>user=<%= request.getRemoteUser() %>
auth=<%= request.getHeader("Authorization") %>
