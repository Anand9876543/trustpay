/**
 * TrustPay Gemini Cyber-Safety Chat Drawer Controller
 * Handles toggling, quick prompts, message streaming/rendering,
 * and conversational cyber-risk queries.
 */

function toggleGeminiChat() {
  const drawer = document.getElementById("geminiChatDrawer");
  if (!drawer) return;
  drawer.classList.toggle("hidden");
  if (!drawer.classList.contains("hidden")) {
    document.getElementById("geminiChatInput").focus();
  }
}

function sendGeminiPrompt(promptText) {
  const input = document.getElementById("geminiChatInput");
  if (!input) return;
  input.value = promptText;
  sendGeminiMessage();
}

function formatMarkdownToHtml(text) {
  if (!text) return "";
  let html = text
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");

  // Bold **text**
  html = html.replace(/\*\*(.*?)\*\*/g, "<strong>$1</strong>");

  // Italic *text*
  html = html.replace(/\*(.*?)\*/g, "<em>$1</em>");

  // Links [text](url)
  html = html.replace(/\[(.*?)\]\((.*?)\)/g, '<a href="$2" target="_blank" style="color: #dc2626; text-decoration: underline;">$1</a>');

  // Bullet points
  html = html.replace(/^• (.*?)$/gm, "<li>$1</li>");
  html = html.replace(/^([0-9]+\.) (.*?)$/gm, "<li>$2</li>");

  // Paragraph breaks
  html = html.replace(/\n\n/g, "<br><br>").replace(/\n/g, "<br>");
  return html;
}

const geminiChatHistory = [];

async function sendGeminiMessage() {
  const input = document.getElementById("geminiChatInput");
  const messagesBox = document.getElementById("geminiChatMessages");
  const text = input.value.trim();
  if (!text) return;

  // Append user bubble
  const userBubble = document.createElement("div");
  userBubble.className = "gemini-bubble user";
  userBubble.innerText = text;
  messagesBox.appendChild(userBubble);

  input.value = "";
  messagesBox.scrollTop = messagesBox.scrollHeight;

  // Append typing bubble
  const typingBubble = document.createElement("div");
  typingBubble.className = "gemini-bubble assistant";
  typingBubble.innerHTML = `<span class="spinner" style="width: 14px; height: 14px; margin-right: 6px;"></span> Consulting Gemini Cyber-Safety AI...`;
  messagesBox.appendChild(typingBubble);
  messagesBox.scrollTop = messagesBox.scrollHeight;

  try {
    const res = await fetch("/api/chat", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ message: text, history: geminiChatHistory })
    });
    const data = await res.json();
    const reply = data.reply || "Sorry, I could not process your query at this moment.";
    geminiChatHistory.push({ role: "user", text });
    geminiChatHistory.push({ role: "assistant", text: reply });
    typingBubble.innerHTML = formatMarkdownToHtml(reply);
  } catch (err) {
    typingBubble.innerHTML = `<span style="color: #dc2626;"><i class="fa-solid fa-triangle-exclamation"></i> Network error: ${err.message}</span>`;
  } finally {
    messagesBox.scrollTop = messagesBox.scrollHeight;
  }
}

// Send on Enter key
document.addEventListener("DOMContentLoaded", () => {
  const input = document.getElementById("geminiChatInput");
  if (input) {
    input.addEventListener("keydown", (e) => {
      if (e.key === "Enter" && !e.shiftKey) {
        e.preventDefault();
        sendGeminiMessage();
      }
    });
  }
});
