<%-- The servlet API's view of a request, one JSON line in /out/tomcat.log:
     the decoded path an app routes on, the merged parameters (query, form
     body and multipart text fields), multipart files, the cookies, the content type. --%><%@ page contentType="text/plain" pageEncoding="UTF-8" import="java.util.*,java.io.*,java.nio.charset.StandardCharsets" %><%!
static String q(String s) {
    StringBuilder b = new StringBuilder("\"");
    for (char c : s.toCharArray()) {
        if (c == '"' || c == '\\') b.append('\\').append(c);
        else if (c < 0x20) b.append(String.format("\\u%04x", (int) c));
        else b.append(c);
    }
    return b.append('"').toString();
}
static void put(StringBuilder b, String k, List<String> vs) {
    if (b.length() > 1) b.append(',');
    b.append(q(k)).append(":[");
    for (int i = 0; i < vs.size(); i++) { if (i > 0) b.append(','); b.append(q(vs.get(i) == null ? "" : vs.get(i))); }
    b.append(']');
}
static final Object LOCK = new Object();
%><%
StringBuilder b = new StringBuilder("{");
String qs = request.getQueryString();
put(b, "id", List.of(Objects.toString(request.getHeader("X-Rig-Id"), "")));
put(b, "raw.proto", List.of(request.getProtocol()));
put(b, "raw.uri", List.of(request.getRequestURI() + (qs == null ? "" : "?" + qs)));
put(b, "path", List.of(request.getPathInfo() == null ? "" : request.getPathInfo()));
put(b, "raw.content_type", Collections.list(request.getHeaders("Content-Type")));
put(b, "content_type", List.of(request.getContentType() == null ? "" : request.getContentType()));
put(b, "raw.cookie", Collections.list(request.getHeaders("Cookie")));
for (Map.Entry<String, String[]> e : request.getParameterMap().entrySet()) put(b, "params." + e.getKey(), Arrays.asList(e.getValue()));
String ct = Objects.toString(request.getContentType(), "");
if (ct.toLowerCase(Locale.ROOT).startsWith("multipart/form-data")) {
    try {
        for (jakarta.servlet.http.Part p : request.getParts()) {
            if (p.getSubmittedFileName() != null) put(b, "files." + p.getName(), List.of(new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8)));
        }
    } catch (Exception e) {
        put(b, "raw.multipart_error", List.of(String.valueOf(e)));
    }
}
if (request.getCookies() != null) for (jakarta.servlet.http.Cookie c : request.getCookies()) put(b, "cookie." + c.getName(), List.of(c.getValue()));
String body = new String(request.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
put(b, "raw.body", List.of(body));
b.append("}\n");
synchronized (LOCK) {
    try (Writer w = new OutputStreamWriter(new FileOutputStream("/out/tomcat.log", true), StandardCharsets.UTF_8)) { w.write(b.toString()); }
}
out.print("ok\n");
%>
