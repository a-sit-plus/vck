// Opens links to other hosts and to the API docs in a new tab, as the MkDocs plugin open-in-new-tab did; Zensical
// does not support it. The API docs are a site of their own, without the manual's navigation.
(function () {
    function mark(root) {
        root.querySelectorAll("a[href]").forEach(function (link) {
            if (link.host && (link.host !== window.location.host || /\/dokka\//.test(link.pathname))) {
                link.target = "_blank";
                link.rel = "noopener";
            }
        });
    }

    // With instant navigation the theme swaps the content without a page load and announces it on document$.
    if (typeof document$ !== "undefined") {
        document$.subscribe(function () { mark(document); });
    } else if (document.readyState === "loading") {
        document.addEventListener("DOMContentLoaded", function () { mark(document); });
    } else {
        mark(document);
    }
})();
