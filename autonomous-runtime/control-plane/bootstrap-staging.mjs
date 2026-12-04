export default {
  fetch() {
    return new Response(null, { status: 404, headers: { "Cache-Control": "no-store" } });
  },
};
