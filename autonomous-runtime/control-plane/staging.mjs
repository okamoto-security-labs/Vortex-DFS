import { mountControlPlane } from "./mount.mjs";

export default mountControlPlane({
  fetch() { return new Response(null, { status: 404 }); },
});
