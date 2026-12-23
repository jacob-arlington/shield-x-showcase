import { readFile, writeFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import CleanCSS from 'clean-css';
import { minify as minifyJs } from 'terser';

const root = dirname(fileURLToPath(new URL('../package.json', import.meta.url)));

async function minifyJavaScript(sourceRelative, targetRelative) {
  const sourcePath = join(root, sourceRelative);
  const targetPath = join(root, targetRelative);
  const source = await readFile(sourcePath, 'utf8');
  const result = await minifyJs(source, {
    compress: {
      passes: 2,
    },
    mangle: true,
    format: {
      comments: /^!/,
    },
  });

  if (!result.code) {
    throw new Error(`Terser did not return output for ${sourceRelative}`);
  }

  await writeFile(targetPath, `${result.code}\n`, 'utf8');
}

async function minifyCss(sourceRelative, targetRelative) {
  const sourcePath = join(root, sourceRelative);
  const targetPath = join(root, targetRelative);
  const source = await readFile(sourcePath, 'utf8');
  const result = new CleanCSS({
    level: 2,
  }).minify(source);

  if (result.errors.length > 0) {
    throw new Error(`CleanCSS failed for ${sourceRelative}: ${result.errors.join('; ')}`);
  }

  await writeFile(targetPath, `${result.styles}\n`, 'utf8');
}

await minifyJavaScript('src/plugin/assets/js/admin.js', 'src/plugin/assets/js/admin.min.js');
await minifyJavaScript('src/plugin/assets/js/dashboard-widget-loader.js', 'src/plugin/assets/js/dashboard-widget-loader.min.js');
await minifyJavaScript('src/plugin/assets/js/reviewed-file-job.js', 'src/plugin/assets/js/reviewed-file-job.min.js');
await minifyCss('src/plugin/assets/css/admin.css', 'src/plugin/assets/css/admin.min.css');
