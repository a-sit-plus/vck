// The UV lamp (extra.css) follows the mouse pointer. Without this script, or on touch screens, it stays in the middle of
// the screen. The position is set on the root, so that it survives instant navigation, and kept for the next page load,
// where main.html restores it before the first paint: after a click on a link, the pointer is still where it was.
(function () {
    var root = document.documentElement;
    var x = parseFloat(root.style.getPropertyValue("--vck-pointer-x"));
    var y = parseFloat(root.style.getPropertyValue("--vck-pointer-y"));
    var pending = false;

    function move() {
        pending = false;
        root.style.setProperty("--vck-pointer-x", x + "px");
        root.style.setProperty("--vck-pointer-y", y + "px");
    }

    window.addEventListener("pointermove", function (event) {
        if (event.pointerType !== "mouse") {
            return;
        }
        x = event.clientX;
        y = event.clientY;
        if (!pending) {
            pending = true;
            window.requestAnimationFrame(move);
        }
    }, {passive: true});

    window.addEventListener("pagehide", function () {
        if (isNaN(x) || isNaN(y)) {
            return;
        }
        try {
            sessionStorage.setItem("vck-pointer", JSON.stringify([x, y]));
        } catch (e) {
            // No storage (private window, blocked site data): the next page starts with the lamp in the middle.
        }
    });
})();
