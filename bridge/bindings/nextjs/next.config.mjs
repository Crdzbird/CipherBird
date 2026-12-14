/*
 * The cipherbird package loads a native engine through koffi, so Next must
 * require it at run time instead of bundling it.
 */
/** @type {import('next').NextConfig} */
const nextConfig = {
  serverExternalPackages: ['cipherbird', 'koffi'],
};
export default nextConfig;
