"""Read one bounded HTML document from stdin inside an OS-isolated subprocess."""

import asyncio
import sys
from contextlib import suppress

from playwright.async_api import TimeoutError as PlaywrightTimeout
from playwright.async_api import async_playwright


async def main() -> None:
    markup = sys.stdin.buffer.read(2097153)
    if len(markup) > 2097152:
        return
    async with async_playwright() as playwright:
        browser = await playwright.chromium.launch(chromium_sandbox=True)
        context = await browser.new_context(
            accept_downloads=False, service_workers="block", offline=True
        )
        await context.route("**/*", lambda route: route.abort())
        await context.route_web_socket("**/*", lambda socket: socket.close())
        page = await context.new_page()
        await page.set_content(
            markup.decode("utf8", errors="replace"), wait_until="domcontentloaded"
        )
        with suppress(PlaywrightTimeout):
            await page.wait_for_function(
                "document.body && document.body.innerText.trim().length >= 40", timeout=1500
            )
        # Project plain rendered text into inert HTML, with no attributes or URLs from the DOM.
        from html import escape

        title = await page.evaluate("document.title.slice(0,300)")
        text = await page.evaluate("document.body.innerText.slice(0,16000)")
        await browser.close()
        sys.stdout.buffer.write(
            (
                "<meta charset=utf-8><title>"
                + escape(title)
                + "</title><p>"
                + escape(text)
                + "</p>"
            ).encode()
        )


if __name__ == "__main__":
    asyncio.run(main())
