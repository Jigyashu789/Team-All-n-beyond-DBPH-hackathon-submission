// Local server that mimics Vercel: static files from web/, functions from api/.
//   npm run dev  ->  http://localhost:3000
import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { extname, join, normalize } from "node:path";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const root = join(fileURLToPath(new URL(".", import.meta.url)), "..");
const types = { ".html": "text/html", ".js": "text/javascript", ".css": "text/css", ".json": "application/json", ".svg": "image/svg+xml", ".png": "image/png" };
const port = Number(process.env.PORT || 3000);

export function makeServer() {
  return createServer(async (req, res) => {
    const { pathname } = new URL(req.url, "http://localhost");
    const fn = pathname.match(/^\/api\/([a-z]+)$/);
    if (fn) {
      try {
        return await require(join(root, "api", `${fn[1]}.js`))(req, res);
      } catch {
        res.statusCode = 404;
        return res.end("Not found");
      }
    }
    const file = normalize(join(root, "web", pathname === "/" ? "index.html" : pathname));
    if (!file.startsWith(join(root, "web"))) { res.statusCode = 403; return res.end(); }
    try {
      const data = await readFile(file);
      res.setHeader("Content-Type", types[extname(file)] || "application/octet-stream");
      res.end(data);
    } catch {
      res.statusCode = 404;
      res.end("Not found");
    }
  });
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  makeServer().listen(port, () => console.log(`http://localhost:${port}`));
}
