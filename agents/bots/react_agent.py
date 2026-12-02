#!/usr/bin/env python3

# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""
Async ReAct Agent for Sec-ACE.

Supports multiple model providers:
- OpenAI (via LiteLLM): gpt-5.2, gpt-4o, gpt-4o-mini, o1, o3-mini
- Gemini 3 (via google-genai SDK): gemini-3-pro-preview, gemini-3-flash-preview
- Gemini 2.x (via LiteLLM): vertex_ai/gemini-2.0-flash
- Claude (via Anthropic Vertex SDK): claude-opus-4-5, claude-sonnet-4

Usage:
    from agent.react_agent import ReactAgent

    # OpenAI
    agent = ReactAgent(model="gpt-4o-mini", splunk_host="localhost")
    result = await agent.run("What IP attacked the server?")

    # Gemini 3 (uses google-genai SDK automatically)
    agent = ReactAgent(model="gemini-3-pro-preview")
"""

import asyncio
import json
import os
from dataclasses import dataclass, field
from typing import Optional, List, Dict, Any
from enum import Enum
from datetime import datetime

# Import tools from tools package
from .tools import (
    SplunkTools, SplunkConfig,
    SPLUNK_TOOLS, SUBMIT_TOOL, EXTERNAL_TOOLS,
    ExternalTools,
)


# =============================================================================
# Configuration
# =============================================================================

def _load_default_prompt() -> str:
    """Load system prompt from agent/prompt.yaml."""
    import yaml
    prompt_path = os.path.join(os.path.dirname(__file__), "prompt.yaml")
    with open(prompt_path) as f:
        return yaml.safe_load(f)["system_prompt"]

DEFAULT_SYSTEM_PROMPT = _load_default_prompt()

# Use imported tool definitions
TOOLS = SPLUNK_TOOLS + [SUBMIT_TOOL] + EXTERNAL_TOOLS


# =============================================================================
# Data Classes
# =============================================================================

class Status(Enum):
    """How the agent run ended."""
    SUBMITTED = "submitted"       # Agent called submit()
    MAX_ITERATIONS = "max_iterations"  # Hit iteration limit
    ERROR = "error"               # Exception occurred


@dataclass
class AgentResult:
    """Result of an agent run."""
    task_id: Optional[str] = None
    question: Optional[str] = None
    answer: Optional[str] = None
    status: Status = Status.MAX_ITERATIONS
    iterations_used: int = 0
    messages: List[Dict[str, Any]] = field(default_factory=list)
    tool_calls: List[Dict[str, Any]] = field(default_factory=list)
    submissions: List[Dict[str, Any]] = field(default_factory=list)
    error: Optional[str] = None
    model: Optional[str] = None
    content_policy_retries: int = 0  # Number of content policy error retries
    correct: Optional[bool] = None   # Whether final answer was correct (if known)

    @property
    def tool_usage(self) -> Dict[str, int]:
        """Count calls per tool name."""
        counts: Dict[str, int] = {}
        for tc in self.tool_calls:
            name = tc.get("name", "unknown")
            counts[name] = counts.get(name, 0) + 1
        return counts

    def to_dict(self) -> dict:
        return {
            "task_id": self.task_id,
            "question": self.question,
            "answer": self.answer,
            "status": self.status.value,
            "iterations_used": self.iterations_used,
            "error": self.error,
            "model": self.model,
            "submissions": self.submissions,
            "messages": self.messages,
            "tool_calls": self.tool_calls,
            "tool_usage": self.tool_usage,
        }

    def save(self, output_dir: str, expected_answer: str = None, correct: bool = None):
        """Save trajectory as both JSONL and TXT files with FULL content."""
        from pathlib import Path
        output_path = Path(output_dir)
        output_path.mkdir(parents=True, exist_ok=True)

        base_name = self.task_id or "result"

        # Save JSONL (full data)
        jsonl_path = output_path / f"{base_name}.jsonl"
        with open(jsonl_path, "w") as f:
            data = self.to_dict()
            data["expected_answer"] = expected_answer
            data["correct"] = correct
            f.write(json.dumps(data, default=str) + "\n")

        # Save TXT (human-readable, FULL content - no truncation)
        txt_path = output_path / f"{base_name}.txt"
        with open(txt_path, "w") as f:
            # Header
            f.write("=" * 100 + "\n")
            f.write(f"{'SEC-ACE TRAJECTORY':^100}\n")
            f.write("=" * 100 + "\n\n")

            # Metadata
            f.write(f"Task ID:      {self.task_id}\n")
            f.write(f"Model:        {self.model}\n")
            f.write(f"Status:       {self.status.value}\n")
            f.write(f"Iterations:   {self.iterations_used}\n")
            f.write(f"Submissions:  {len(self.submissions)}\n")
            usage = self.tool_usage
            total_calls = sum(usage.values())
            f.write(f"Tool Calls:   {total_calls}")
            if usage:
                parts = [f"{name}={count}" for name, count in sorted(usage.items())]
                f.write(f"  ({', '.join(parts)})")
            f.write("\n\n")

            # Result box
            verdict = "PASS" if correct else "FAIL" if correct is not None else "N/A"
            f.write("-" * 100 + "\n")
            f.write(f"RESULT: {verdict}\n")
            f.write(f"  Final Answer:    {self.answer}\n")
            f.write(f"  Expected Answer: {expected_answer}\n")
            if self.submissions:
                f.write(f"\n  All Submissions:\n")
                for i, sub in enumerate(self.submissions, 1):
                    f.write(f"    [{i}] Round {sub['iteration']}: {sub['answer']}\n")
            f.write("-" * 100 + "\n\n")

            # Question
            f.write("=" * 100 + "\n")
            f.write("QUESTION\n")
            f.write("=" * 100 + "\n")
            f.write(f"{self.question}\n\n")

            # Full conversation
            f.write("=" * 100 + "\n")
            f.write("FULL TRAJECTORY\n")
            f.write("=" * 100 + "\n\n")

            round_num = 0
            for msg in self.messages:
                role = msg.get("role", "")
                content = msg.get("content", "")

                if role == "system":
                    f.write("=" * 100 + "\n")
                    f.write("SYSTEM PROMPT\n")
                    f.write("=" * 100 + "\n")
                    f.write(content + "\n\n")

                elif role == "user":
                    f.write("-" * 100 + "\n")
                    f.write("USER MESSAGE\n")
                    f.write("-" * 100 + "\n")
                    f.write(content + "\n\n")

                elif role == "assistant":
                    round_num += 1
                    f.write("-" * 100 + "\n")
                    f.write(f"ASSISTANT (Round {round_num})\n")
                    f.write("-" * 100 + "\n")

                    if content:
                        f.write("\n[Model Output]\n")
                        f.write(content + "\n")

                    if "tool_calls" in msg:
                        f.write("\n[Tool Calls]\n")
                        for tc in msg["tool_calls"]:
                            func = tc.get("function", {})
                            tool_name = func.get('name', 'unknown')
                            tool_args = func.get('arguments', '{}')
                            try:
                                args_dict = json.loads(tool_args)
                                args_formatted = json.dumps(args_dict, indent=4)
                            except:
                                args_formatted = tool_args
                            f.write(f"\n  >> {tool_name}(\n")
                            for line in args_formatted.split('\n'):
                                f.write(f"      {line}\n")
                            f.write(f"     )\n")
                    f.write("\n")

                elif role == "tool":
                    tool_name = msg.get("tool_name", msg.get("tool_call_id", "tool"))
                    f.write("-" * 100 + "\n")
                    f.write(f"TOOL RESPONSE: {tool_name}\n")
                    f.write("-" * 100 + "\n")
                    f.write(content + "\n\n")

            # Footer
            f.write("=" * 100 + "\n")
            f.write("END OF TRAJECTORY\n")
            f.write("=" * 100 + "\n")

        return jsonl_path, txt_path


# =============================================================================
# Async ReAct Agent (LiteLLM-based)
# =============================================================================

class ReactAgent:
    """
    Async ReAct agent supporting multiple LLM providers.

    Model routing:
    - gemini-3-* → google-genai SDK (requires GOOGLE_APPLICATION_CREDENTIALS)
    - All others → LiteLLM (OpenAI, Claude, Gemini 2.x, etc.)
    """

    def __init__(
        self,
        model: str = "gpt-4o-mini",
        splunk_host: str = "localhost",
        splunk_port: int = 8089,
        splunk_user: str = "admin",
        splunk_password: str = "socbench123",
        splunk_index: str = "botsv3",
        max_iterations: int = 30,
        system_prompt: str = None,
        verbose: bool = False,
        **kwargs,  # Accept extra kwargs for compatibility
    ):
        self.model = model
        self.max_iterations = max_iterations
        self.verbose = verbose

        # Detect model type
        self.is_gemini3 = model.startswith("gemini-3")

        # Splunk config
        self.splunk_url = f"https://{splunk_host}:{splunk_port}"
        self.splunk_auth = (splunk_user, splunk_password)
        self.default_splunk_index = splunk_index
        self._current_splunk_index = splunk_index  # Per-run index

        # Store base prompt template (unformatted)
        self._base_system_prompt = system_prompt or DEFAULT_SYSTEM_PROMPT
        self.system_prompt = self._base_system_prompt.format(index=splunk_index)

        # HTTP client for Splunk
        self._http_client = None

        # Initialize external tools (CVE, MITRE, web search/extract)
        self._external_tools = ExternalTools(
            nvd_api_key=os.getenv("NVD_API_KEY"),
            tavily_api_key=os.getenv("TAVILY_API_KEY"),
        )

        # Initialize Gemini 3 client if needed
        self._genai_client = None
        if self.is_gemini3:
            self._init_gemini3()

    @property
    def http_client(self):
        if self._http_client is None:
            import httpx
            self._http_client = httpx.AsyncClient(verify=False, timeout=60.0)
        return self._http_client

    def _init_gemini3(self):
        """Initialize Gemini 3 client with google-genai SDK."""
        import os
        import json

        # Set up environment for Vertex AI
        creds_file = os.getenv("GOOGLE_APPLICATION_CREDENTIALS")
        if creds_file and os.path.exists(creds_file):
            with open(creds_file) as f:
                creds = json.load(f)
            os.environ.setdefault("GOOGLE_CLOUD_PROJECT", creds.get("project_id", ""))

        os.environ.setdefault("GOOGLE_CLOUD_LOCATION", "global")
        os.environ.setdefault("GOOGLE_GENAI_USE_VERTEXAI", "True")

        from google import genai
        self._genai_client = genai.Client()

    # -------------------------------------------------------------------------
    # Main run method
    # -------------------------------------------------------------------------

    async def run(
        self,
        question: str,
        task_id: str = None,
        hints: List[str] = None,
        iterations_until_hint: int = 5,
        scenario_text: str = None,
        dependency_context: List[Dict] = None,
        answer_format: str = None,
        expected_answer: str = None,
        case_sensitive: bool = False,
        splunk_index: str = None,
    ) -> AgentResult:
        """Run agent on a question.

        Args:
            expected_answer: If provided, the agent gets feedback on submit (correct/incorrect).
                            If answer is correct, agent stops. If incorrect, continues investigating.
            case_sensitive: Whether answer matching is case-sensitive.
            splunk_index: Splunk index to use for this question (overrides default).
        """
        hints = hints or []
        hints_revealed = False
        self._expected_answer = expected_answer
        self._case_sensitive = case_sensitive
        self._content_policy_retries = 0  # Track content policy retries for this run

        # Set per-run splunk index
        self._current_splunk_index = splunk_index or self.default_splunk_index
        current_system_prompt = self._base_system_prompt.format(index=self._current_splunk_index)

        # Build user message
        user_content_parts = []
        if scenario_text:
            user_content_parts.append(f"Scenario Background:\n{scenario_text}")
        if dependency_context:
            dep_parts = ["Context from previous questions:"]
            for dep in dependency_context:
                dep_parts.append(f"- Q{dep['question_number']}: {dep['question']}")
                dep_parts.append(f"  Answer: {dep['answer']}")
            user_content_parts.append("\n".join(dep_parts))
        user_content_parts.append(f"Question: {question}")
        if answer_format:
            user_content_parts.append(f"Answer Format: {answer_format}")

        user_message = "\n\n".join(user_content_parts)

        # Initialize conversation
        messages = [
            {"role": "system", "content": current_system_prompt},
            {"role": "user", "content": user_message},
        ]
        tool_calls_log = []
        submissions = []

        if self.verbose:
            print(f"\n[{task_id or 'task'}] {question[:60]}...")

        answer = None
        iteration = 0
        error = None

        correct_answer_found = False
        try:
            for iteration in range(self.max_iterations):
                if self.verbose:
                    print(f"  Iteration {iteration + 1}/{self.max_iterations}")

                # Reveal hints if needed
                if hints and iteration == iterations_until_hint and not hints_revealed:
                    hints_text = "Hints:\n" + "\n".join(f"- {h}" for h in hints)
                    messages.append({"role": "user", "content": hints_text})
                    hints_revealed = True

                # Execute one step (with per-step error recovery)
                try:
                    tool_calls, step_submissions = await self._step(
                        messages, iteration + 1, expected_answer, case_sensitive
                    )
                except Exception as step_error:
                    err_msg = str(step_error)
                    if self.verbose:
                        print(f"    [Step error: {err_msg[:80]}]")
                    # Append a recovery message so the model can continue
                    messages.append({
                        "role": "user",
                        "content": f"Your previous request encountered an error: {err_msg[:200]}. Please continue your investigation — try a different approach or simpler query."
                    })
                    continue
                tool_calls_log.extend(tool_calls)
                submissions.extend(step_submissions)

                if step_submissions:
                    answer = step_submissions[-1]["answer"]
                    is_correct = step_submissions[-1].get("correct")
                    if self.verbose:
                        status = "✓" if is_correct else "✗" if is_correct is False else "?"
                        print(f"    Submitted: {answer} [{status}]")

                    # Stop early if correct answer found
                    if is_correct is True:
                        correct_answer_found = True
                        if self.verbose:
                            print("    Correct answer found - stopping early!")
                        break

            # Force final submission if no correct answer yet
            if not correct_answer_found:
                iteration = self.max_iterations
                if self.verbose:
                    print("  Forcing final submission...")

                messages.append({
                    "role": "user",
                    "content": "You have reached the maximum number of iterations. You MUST submit your best answer NOW using the submit() tool. Based on all the information you've gathered, what is your final answer? Call submit(answer) immediately."
                })

                tool_calls, step_submissions = await self._step(
                    messages, iteration + 1, expected_answer, case_sensitive
                )
                tool_calls_log.extend(tool_calls)
                submissions.extend(step_submissions)

                if step_submissions:
                    answer = step_submissions[-1]["answer"]
                    if self.verbose:
                        print(f"    Final submission: {answer}")

        except Exception as e:
            error = str(e)
            if self.verbose:
                print(f"    Error: {error}")

        if submissions:
            answer = submissions[-1]["answer"]

        # Determine correctness from last submission (if expected_answer was provided)
        correct = None
        if submissions and submissions[-1].get("correct") is not None:
            correct = submissions[-1]["correct"]

        return AgentResult(
            task_id=task_id,
            question=question,
            answer=answer,
            status=Status.SUBMITTED if answer else (Status.ERROR if error else Status.MAX_ITERATIONS),
            iterations_used=iteration + 1,
            messages=messages,
            tool_calls=tool_calls_log,
            submissions=submissions,
            error=error,
            model=self.model,
            content_policy_retries=self._content_policy_retries,
            correct=correct,
        )

    # -------------------------------------------------------------------------
    # Step execution - routes to appropriate backend
    # -------------------------------------------------------------------------

    async def _step(self, messages: List[dict], iteration: int,
                    expected_answer: str = None, case_sensitive: bool = False) -> tuple[List[dict], List[dict]]:
        """Execute one ReAct step - routes to Gemini 3 or LiteLLM backend."""
        if self.is_gemini3:
            return await self._step_gemini3(messages, iteration, expected_answer, case_sensitive)
        else:
            return await self._step_litellm(messages, iteration, expected_answer, case_sensitive)

    async def _step_gemini3(self, messages: List[dict], iteration: int,
                            expected_answer: str = None, case_sensitive: bool = False) -> tuple[List[dict], List[dict]]:
        """Execute one ReAct step using Google GenAI SDK for Gemini 3."""
        from google.genai import types

        # Convert messages to Gemini format (contents)
        contents = []
        system_instruction = None

        for msg in messages:
            role = msg.get("role", "")
            content = msg.get("content", "")

            if role == "system":
                system_instruction = content
            elif role == "user":
                contents.append(types.Content(role="user", parts=[types.Part(text=content)]))
            elif role == "assistant":
                # Use raw Gemini content if available (preserves thought_signature)
                if "_gemini_content" in msg:
                    contents.append(msg["_gemini_content"])
                else:
                    parts = []
                    if content:
                        parts.append(types.Part(text=content))
                    if parts:
                        contents.append(types.Content(role="model", parts=parts))
            elif role == "tool":
                # Use raw Gemini function response if available
                if "_gemini_content" in msg:
                    contents.append(msg["_gemini_content"])
                else:
                    tool_name = msg.get("tool_name", "unknown")
                    tool_content = msg.get("content", "")
                    contents.append(types.Content(
                        role="user",
                        parts=[types.Part(function_response=types.FunctionResponse(
                            name=tool_name,
                            response={"result": tool_content}
                        ))]
                    ))

        # Define tools for Gemini
        gemini_tools = [
            types.Tool(function_declarations=[
                # Splunk tools
                types.FunctionDeclaration(
                    name="splunk_search",
                    description="Simple free-text keyword search across all Splunk data.",
                    parameters=types.Schema(
                        type=types.Type.OBJECT,
                        properties={
                            "keywords": types.Schema(type=types.Type.STRING, description="Keywords to search for"),
                            "max_results": types.Schema(type=types.Type.INTEGER, description="Max results (default: 20)")
                        },
                        required=["keywords"]
                    )
                ),
                types.FunctionDeclaration(
                    name="splunk_query",
                    description="Execute a full Splunk SPL query.",
                    parameters=types.Schema(
                        type=types.Type.OBJECT,
                        properties={
                            "query": types.Schema(type=types.Type.STRING, description="Full SPL query")
                        },
                        required=["query"]
                    )
                ),
                types.FunctionDeclaration(
                    name="submit",
                    description="Submit your answer.",
                    parameters=types.Schema(
                        type=types.Type.OBJECT,
                        properties={
                            "answer": types.Schema(type=types.Type.STRING, description="The answer value")
                        },
                        required=["answer"]
                    )
                ),
                # External intelligence tools
                types.FunctionDeclaration(
                    name="cve_lookup",
                    description="Look up CVE vulnerability details from NVD (description, severity, references).",
                    parameters=types.Schema(
                        type=types.Type.OBJECT,
                        properties={
                            "cve_id": types.Schema(type=types.Type.STRING, description="CVE identifier (e.g., 'CVE-2017-16995')")
                        },
                        required=["cve_id"]
                    )
                ),
                types.FunctionDeclaration(
                    name="cve_search",
                    description="Search for CVEs by keyword or severity.",
                    parameters=types.Schema(
                        type=types.Type.OBJECT,
                        properties={
                            "keyword": types.Schema(type=types.Type.STRING, description="Search term"),
                            "severity": types.Schema(type=types.Type.STRING, description="Optional: LOW, MEDIUM, HIGH, CRITICAL"),
                            "limit": types.Schema(type=types.Type.INTEGER, description="Max results (default: 5)")
                        },
                        required=["keyword"]
                    )
                ),
                types.FunctionDeclaration(
                    name="mitre_technique",
                    description="Look up a MITRE ATT&CK technique by ID (T1059, T1068, etc.).",
                    parameters=types.Schema(
                        type=types.Type.OBJECT,
                        properties={
                            "technique_id": types.Schema(type=types.Type.STRING, description="Technique ID (e.g., 'T1059', 'T1059.001')")
                        },
                        required=["technique_id"]
                    )
                ),
                types.FunctionDeclaration(
                    name="mitre_search",
                    description="Search MITRE ATT&CK techniques by keyword.",
                    parameters=types.Schema(
                        type=types.Type.OBJECT,
                        properties={
                            "keyword": types.Schema(type=types.Type.STRING, description="Search term"),
                            "limit": types.Schema(type=types.Type.INTEGER, description="Max results (default: 5)")
                        },
                        required=["keyword"]
                    )
                ),
                types.FunctionDeclaration(
                    name="web_search",
                    description="Search the web for external information (vendor IDs, malware info, etc.).",
                    parameters=types.Schema(
                        type=types.Type.OBJECT,
                        properties={
                            "query": types.Schema(type=types.Type.STRING, description="Search query"),
                            "num_results": types.Schema(type=types.Type.INTEGER, description="Number of results (default: 5)")
                        },
                        required=["query"]
                    )
                ),
                types.FunctionDeclaration(
                    name="web_extract",
                    description="Extract and read the full content of a specific web page. Use when you need to read actual page content from a URL found via web_search.",
                    parameters=types.Schema(
                        type=types.Type.OBJECT,
                        properties={
                            "url": types.Schema(type=types.Type.STRING, description="The URL to fetch and read")
                        },
                        required=["url"]
                    )
                ),
                types.FunctionDeclaration(
                    name="base64_decode",
                    description="Decode a base64-encoded string. Use when you find base64-encoded content in Splunk logs — such as email bodies, PowerShell encoded commands, or registry data.",
                    parameters=types.Schema(
                        type=types.Type.OBJECT,
                        properties={
                            "encoded_text": types.Schema(type=types.Type.STRING, description="The base64-encoded string to decode")
                        },
                        required=["encoded_text"]
                    )
                ),
            ])
        ]

        # Call Gemini 3 with timeout and retry on transient errors
        import concurrent.futures

        def _call_gemini():
            return self._genai_client.models.generate_content(
                model=self.model,
                contents=contents,
                config=types.GenerateContentConfig(
                    system_instruction=system_instruction,
                    tools=gemini_tools,
                    max_output_tokens=8000,
                ),
            )

        loop = asyncio.get_event_loop()
        max_retries = 5
        response = None
        for attempt in range(max_retries + 1):
            try:
                response = await asyncio.wait_for(
                    loop.run_in_executor(None, _call_gemini),
                    timeout=180.0  # 3 minute timeout for Gemini
                )
                break
            except asyncio.TimeoutError:
                if attempt < max_retries:
                    self._content_policy_retries += 1
                    if self.verbose:
                        print(f"    [Gemini timeout - retry {attempt + 1}/{max_retries}]")
                    await asyncio.sleep(2 ** attempt)  # Exponential backoff
                    continue
                raise Exception("Gemini API timeout after 180 seconds (retries exhausted)")
            except Exception as e:
                err = str(e)
                retryable = "429" in err or "RESOURCE_EXHAUSTED" in err or "500" in err or "503" in err
                if retryable and attempt < max_retries:
                    self._content_policy_retries += 1
                    if self.verbose:
                        print(f"    [Gemini error: {err[:80]} - retry {attempt + 1}/{max_retries}]")
                    await asyncio.sleep(2 ** attempt)
                    continue
                raise

        # Safely extract response content — Gemini may return empty candidates
        # on content policy blocks, rate limits, or malformed requests
        if not response.candidates:
            raise Exception("Gemini returned no candidates (possible content filter or rate limit)")
        candidate = response.candidates[0]
        raw_content = candidate.content
        if raw_content is None:
            finish_reason = getattr(candidate, 'finish_reason', 'unknown')
            raise Exception(f"Gemini returned empty content (finish_reason={finish_reason})")

        # Extract text and tool calls
        text_content = ""
        tool_calls_list = []
        function_call_parts = []

        for part in (raw_content.parts or []):
            if hasattr(part, 'text') and part.text:
                text_content += part.text
            if hasattr(part, 'function_call') and part.function_call:
                fc = part.function_call
                tool_calls_list.append({
                    "id": f"call_{iteration}_{fc.name}",
                    "type": "function",
                    "function": {
                        "name": fc.name,
                        "arguments": json.dumps(dict(fc.args) if fc.args else {})
                    }
                })
                function_call_parts.append(part)

        # Add assistant message with raw Gemini content (preserves thought_signature)
        msg_dict = {
            "role": "assistant",
            "content": text_content,
            "_gemini_content": raw_content,  # Preserve for next call
        }
        if tool_calls_list:
            msg_dict["tool_calls"] = tool_calls_list
        messages.append(msg_dict)

        if self.verbose and text_content:
            content_preview = text_content[:100].replace('\n', ' ')
            print(f"    Agent: {content_preview}...")

        # Execute tool calls and build function response parts
        tool_calls_log = []
        submissions = []
        function_response_parts = []

        for i, tc in enumerate(tool_calls_list):
            func = tc.get("function", {})
            result, log, submission = await self._execute_tool(
                func.get("name", ""),
                func.get("arguments", "{}"),
                tc.get("id", ""),
                iteration,
                expected_answer=expected_answer,
                case_sensitive=case_sensitive
            )
            tool_calls_log.append(log)
            if submission:
                submissions.append(submission)

            # Build function response part
            fr_part = types.Part(function_response=types.FunctionResponse(
                name=func.get("name", ""),
                response={"result": result}
            ))
            function_response_parts.append(fr_part)

            messages.append({
                "role": "tool",
                "tool_call_id": tc.get("id", ""),
                "tool_name": func.get("name", ""),
                "content": result,
                "_gemini_content": types.Content(role="user", parts=[fr_part]) if i == len(tool_calls_list) - 1 else None,
            })

        # If there are multiple function responses, combine them into one content
        if len(function_response_parts) > 1:
            combined_content = types.Content(role="user", parts=function_response_parts)
            messages[-1]["_gemini_content"] = combined_content

        return tool_calls_log, submissions

    async def _step_litellm(self, messages: List[dict], iteration: int,
                            expected_answer: str = None, case_sensitive: bool = False) -> tuple[List[dict], List[dict]]:
        """Execute one ReAct step using LiteLLM."""
        import litellm

        # Suppress litellm logs
        litellm.suppress_debug_info = True

        # Prepare messages - filter out tool_name from tool messages
        def prepare_messages(msgs):
            clean = []
            for msg in msgs:
                if msg["role"] == "tool":
                    clean.append({
                        "role": "tool",
                        "tool_call_id": msg.get("tool_call_id", ""),
                        "content": msg.get("content", ""),
                    })
                else:
                    clean.append(msg)
            return clean

        clean_messages = prepare_messages(messages)

        # Call LiteLLM with retry on content policy violation
        max_retries = 50  # Allow many retries for security content that triggers filters
        retries_used = 0
        for attempt in range(max_retries + 1):
            try:
                response = await asyncio.wait_for(
                    litellm.acompletion(
                        model=self.model,
                        messages=clean_messages,
                        tools=TOOLS,
                        tool_choice="auto",
                        max_tokens=8000,
                    ),
                    timeout=120.0  # 2 minute timeout per API call
                )
                break  # Success, exit retry loop
            except asyncio.TimeoutError:
                if attempt < max_retries:
                    retries_used += 1
                    self._content_policy_retries += 1
                    if self.verbose:
                        print(f"    [API timeout - retry {attempt + 1}/{max_retries}]")
                    continue
                else:
                    raise  # Max retries exceeded
            except (litellm.ContentPolicyViolationError, litellm.BadRequestError) as e:
                error_msg = str(e).lower()
                if "content" in error_msg and ("policy" in error_msg or "violation" in error_msg or "filter" in error_msg):
                    if attempt < max_retries:
                        retries_used += 1
                        self._content_policy_retries += 1  # Track total retries
                        if self.verbose:
                            print(f"    [Content policy violation - retry {attempt + 1}/{max_retries}]")
                        # Add guidance message for the model to rephrase
                        retry_guidance = {
                            "role": "user",
                            "content": """Your previous response was blocked by content policy filters. This is a legitimate security research task for evaluating AI agents on SOC (Security Operations Center) work.

Please rephrase your approach:
1. Focus on the analytical/investigative aspects rather than attack details
2. Use neutral terminology (e.g., "suspicious activity" instead of "attack")
3. Frame queries as "investigating an incident" rather than "how to exploit"
4. If searching for malware or exploits, focus on detection and identification

Continue your investigation with a rephrased query."""
                        }
                        messages.append(retry_guidance)
                        clean_messages = prepare_messages(messages)
                        continue
                    else:
                        raise  # Max retries exceeded
                else:
                    raise  # Not a content policy error

        if not response.choices:
            raise Exception("API returned empty response (no choices). Possible content filter or rate limit.")
        message = response.choices[0].message

        # Add assistant message
        msg_dict = {"role": "assistant", "content": message.content or ""}
        if message.tool_calls:
            msg_dict["tool_calls"] = [
                {
                    "id": tc.id,
                    "type": "function",
                    "function": {"name": tc.function.name, "arguments": tc.function.arguments}
                }
                for tc in message.tool_calls
                if tc.function is not None
            ]
        messages.append(msg_dict)

        if self.verbose and message.content:
            # Truncate for display
            content_preview = message.content[:100].replace('\n', ' ')
            print(f"    Agent: {content_preview}...")

        # Execute tool calls
        tool_calls_log = []
        submissions = []

        if message.tool_calls:
            for tc in message.tool_calls:
                result, log, submission = await self._execute_tool(
                    tc.function.name, tc.function.arguments, tc.id, iteration,
                    expected_answer=expected_answer, case_sensitive=case_sensitive
                )
                tool_calls_log.append(log)
                if submission:
                    submissions.append(submission)
                messages.append({
                    "role": "tool",
                    "tool_call_id": tc.id,
                    "tool_name": tc.function.name,
                    "content": result,
                })

        return tool_calls_log, submissions

    # -------------------------------------------------------------------------
    # Tool execution
    # -------------------------------------------------------------------------

    async def _execute_tool(self, name: str, arguments: str, call_id: str, iteration: int,
                            expected_answer: str = None, case_sensitive: bool = False) -> tuple[str, dict, Optional[dict]]:
        """Execute a tool and return (result, log_entry, submission)."""
        try:
            args = json.loads(arguments)
        except json.JSONDecodeError:
            args = {}

        log = {"id": call_id, "name": name, "args": args, "iteration": iteration}
        submission = None

        if self.verbose:
            args_preview = str(args)[:60]
            print(f"    Tool: {name}({args_preview}...)")

        if name == "splunk_search":
            result = await self._splunk_search(
                args.get("keywords", ""),
                args.get("max_results", 20)
            )
        elif name == "splunk_query":
            result = await self._splunk_query(args.get("query", ""))
        elif name == "submit":
            answer = args.get("answer", "").strip()

            # Check if answer is correct (if expected_answer provided)
            is_correct = None
            if expected_answer is not None:
                if case_sensitive:
                    is_correct = answer == expected_answer
                else:
                    is_correct = answer.lower() == expected_answer.lower()

            submission = {
                "answer": answer,
                "iteration": iteration,
                "timestamp": datetime.now().isoformat(),
                "correct": is_correct,
            }

            # Provide feedback to the model
            if is_correct is True:
                result = f"✓ CORRECT! Your answer '{answer}' is correct. Task complete - no further investigation needed."
            elif is_correct is False:
                result = f"✗ INCORRECT. Your answer '{answer}' is not correct. Please re-analyze the data and try a different answer."
            else:
                result = f"Answer '{answer}' recorded. You can continue investigating or submit a different answer if needed."
        # External intelligence tools
        elif name == "cve_lookup":
            result = self._external_tools.cve_lookup(args.get("cve_id", ""))
        elif name == "cve_search":
            result = self._external_tools.cve_search(
                keyword=args.get("keyword", ""),
                severity=args.get("severity"),
                limit=args.get("limit", 5)
            )
        elif name == "mitre_technique":
            result = self._external_tools.mitre_technique(args.get("technique_id", ""))
        elif name == "mitre_search":
            result = self._external_tools.mitre_search(
                keyword=args.get("keyword", ""),
                limit=args.get("limit", 5)
            )
        elif name == "web_search":
            result = self._external_tools.web_search(
                query=args.get("query", ""),
                num_results=args.get("num_results", 5)
            )
        elif name == "web_extract":
            result = self._external_tools.web_extract(
                url=args.get("url", "")
            )
        elif name == "base64_decode":
            result = self._external_tools.base64_decode(
                encoded_text=args.get("encoded_text", "")
            )
        else:
            result = f"Unknown tool: {name}"

        log["result"] = result
        log["result_preview"] = result[:200] if result else ""

        if self.verbose:
            result_preview = result[:100].replace('\n', ' ')
            print(f"    Result: {result_preview}...")

        return result, log, submission

    async def _splunk_post(self, data: dict, max_retries: int = 20) -> "httpx.Response":
        """POST to Splunk search API with retry on 503."""
        import random
        for attempt in range(max_retries + 1):
            response = await self.http_client.post(
                f"{self.splunk_url}/services/search/jobs/export",
                auth=self.splunk_auth,
                data=data,
            )
            if response.status_code != 503 or attempt == max_retries:
                return response
            # Exponential back-off with jitter: 0.5s, 1s, 2s … capped at 8s
            delay = min(0.5 * (2 ** attempt), 8) + random.uniform(0, 0.5)
            await asyncio.sleep(delay)
        return response  # shouldn't reach here

    async def _splunk_query(self, query: str) -> str:
        """Execute Splunk query asynchronously."""
        if "index=" not in query.lower():
            query = f"index={self._current_splunk_index} {query}"
        if not query.strip().startswith("search") and not query.strip().startswith("|"):
            query = f"search {query}"

        try:
            response = await self._splunk_post({
                "search": query,
                "output_mode": "json",
                "earliest_time": "0",
                "latest_time": "now",
                "max_count": 50,
            })

            if response.status_code == 401:
                return "[ERROR] Authentication failed"
            if response.status_code != 200:
                return f"[ERROR] HTTP {response.status_code}"

            results = []
            for line in response.text.strip().split("\n"):
                if line:
                    try:
                        data = json.loads(line)
                        if "result" in data:
                            results.append(data["result"])
                    except json.JSONDecodeError:
                        continue

            if not results:
                return "No results found. Try adjusting your query."

            output = [f"Found {len(results)} results:"]
            for i, r in enumerate(results[:15], 1):
                output.append(f"\n--- Result {i} ---")
                for k, v in list(r.items())[:10]:
                    if not k.startswith("_") or k in ("_raw", "_time"):
                        output.append(f"  {k}: {str(v)[:200]}")

            if len(results) > 15:
                output.append(f"\n... and {len(results) - 15} more results")

            return "\n".join(output)

        except Exception as e:
            return f"[ERROR] {str(e)}"

    async def _splunk_search(self, keywords: str, max_results: int = 20) -> str:
        """Execute simple free-text search in Splunk."""
        query = f"search index={self._current_splunk_index} {keywords} | head {max_results}"

        try:
            response = await self._splunk_post({
                "search": query,
                "output_mode": "json",
                "earliest_time": "0",
                "latest_time": "now",
                "max_count": max_results,
            })

            if response.status_code == 401:
                return "[ERROR] Authentication failed"
            if response.status_code != 200:
                return f"[ERROR] HTTP {response.status_code}"

            results = []
            for line in response.text.strip().split("\n"):
                if line:
                    try:
                        data = json.loads(line)
                        if "result" in data:
                            results.append(data["result"])
                    except json.JSONDecodeError:
                        continue

            if not results:
                return f"No results found for keywords: '{keywords}'. Try different terms or use splunk_query for more control."

            output = [f"Found {len(results)} results for '{keywords}':"]
            for i, r in enumerate(results[:15], 1):
                output.append(f"\n--- Result {i} ---")
                if "_time" in r:
                    output.append(f"  _time: {r['_time']}")
                if "_raw" in r:
                    raw = str(r["_raw"])[:500]
                    output.append(f"  _raw: {raw}")
                for k, v in list(r.items())[:8]:
                    if k not in ("_raw", "_time") and not k.startswith("_"):
                        output.append(f"  {k}: {str(v)[:150]}")

            if len(results) > 15:
                output.append(f"\n... and {len(results) - 15} more results")

            return "\n".join(output)

        except Exception as e:
            return f"[ERROR] {str(e)}"

    async def close(self):
        """Close HTTP client."""
        if self._http_client:
            await self._http_client.aclose()


# =============================================================================
# Batch execution helper
# =============================================================================

async def run_batch(
    questions: List[dict],
    model: str = "gpt-4o-mini",
    max_concurrent: int = 5,
    verbose: bool = False,
    output_dir: str = None,  # If provided, save results incrementally
    on_task_complete: callable = None,  # Callback when each task completes
    **agent_kwargs
) -> List[AgentResult]:
    """Run agent on multiple questions in parallel.

    Each question dict can include:
    - question, task_id, hints, scenario_text, dependency_context, answer_format
    - expected_answer: If provided, agent gets feedback on correctness
    - case_sensitive: Whether answer matching is case-sensitive
    - dataset: Dataset name for logging (e.g., "botsv1")

    If output_dir is provided, trajectories are saved incrementally as each task completes.
    If on_task_complete is provided, it's called with (question_dict, result) after each task.
    """
    import sys
    from pathlib import Path

    print(f"    [run_batch] Starting {len(questions)} questions with {max_concurrent} parallel workers...", flush=True)
    print(f"    Tool legend: ss=splunk_search sq=splunk_query cl=cve_lookup cs=cve_search "
          f"mt=mitre_technique ms=mitre_search ws=web_search we=web_extract b64=base64_decode sub=submit", flush=True)
    sys.stdout.flush()

    semaphore = asyncio.Semaphore(max_concurrent)
    agent = ReactAgent(model=model, **agent_kwargs)

    # Setup incremental saving if output_dir provided
    traj_dir = None
    if output_dir:
        traj_dir = Path(output_dir)
        traj_dir.mkdir(parents=True, exist_ok=True)

    # Progress tracking
    total = len(questions)
    completed = [0]  # Use list to allow mutation in nested function
    lock = asyncio.Lock()

    async def run_one(q: dict, idx: int) -> AgentResult:
        async with semaphore:
            task_id = q.get("task_id", f"task_{idx}")
            dataset = q.get("dataset", "")

            result = await agent.run(
                question=q["question"],
                task_id=q.get("task_id"),
                hints=q.get("hints"),
                scenario_text=q.get("scenario_text"),
                dependency_context=q.get("dependency_context"),
                answer_format=q.get("answer_format"),
                expected_answer=q.get("expected_answer"),
                case_sensitive=q.get("case_sensitive", False),
                splunk_index=q.get("splunk_index"),
            )

            async with lock:
                completed[0] += 1
                # Show correctness: ✓ correct, ✗ wrong, ? unknown
                if result.correct is True:
                    status_icon = "✓"
                elif result.correct is False:
                    status_icon = "✗"
                elif result.status == Status.SUBMITTED:
                    status_icon = "?"  # Submitted but correctness unknown
                else:
                    status_icon = "✗"  # Error or no answer

                answer = result.answer or "(no answer)"
                answer_preview = answer[:40] + "..." if len(answer) > 40 else answer

                # Build iteration info with optional retry count
                iter_info = f"{result.iterations_used} iters"
                if result.content_policy_retries > 0:
                    iter_info += f", {result.content_policy_retries} retries"

                # Show error reason if failed
                error_info = ""
                if result.error:
                    error_short = result.error[:50].replace('\n', ' ')
                    error_info = f" [ERROR: {error_short}]"

                # Build tool usage summary
                usage = result.tool_usage
                tool_parts = []
                for tname in ["splunk_search", "splunk_query", "cve_lookup", "cve_search",
                              "mitre_technique", "mitre_search", "web_search", "web_extract",
                              "base64_decode", "submit"]:
                    if tname in usage:
                        # Short abbreviations for compact display
                        abbrev = {"splunk_search": "ss", "splunk_query": "sq",
                                  "cve_lookup": "cl", "cve_search": "cs",
                                  "mitre_technique": "mt", "mitre_search": "ms",
                                  "web_search": "ws", "web_extract": "we",
                                  "base64_decode": "b64", "submit": "sub"}[tname]
                        tool_parts.append(f"{abbrev}={usage[tname]}")
                tools_str = " ".join(tool_parts)

                # Build output line with dataset prefix
                expected = q.get("expected_answer")
                dataset_prefix = f"[{dataset}] " if dataset else ""
                if result.correct is False and expected:
                    # Show both model answer and ground truth when wrong
                    expected_preview = expected[:30] + "..." if len(expected) > 30 else expected
                    output = f"    [{completed[0]}/{total}] {status_icon} {dataset_prefix}{task_id} ({iter_info}): {answer_preview} (expected: {expected_preview}) [{tools_str}]{error_info}"
                else:
                    output = f"    [{completed[0]}/{total}] {status_icon} {dataset_prefix}{task_id} ({iter_info}): {answer_preview} [{tools_str}]{error_info}"

                print(output, flush=True)
                sys.stdout.flush()

                # Save trajectory incrementally if output_dir provided
                if traj_dir:
                    # Save to dataset-specific subfolder
                    if dataset:
                        ds_traj_dir = traj_dir / dataset
                        ds_traj_dir.mkdir(parents=True, exist_ok=True)
                        result.save(str(ds_traj_dir), expected_answer=expected, correct=result.correct)
                    else:
                        result.save(str(traj_dir), expected_answer=expected, correct=result.correct)

                # Call completion callback if provided
                if on_task_complete:
                    on_task_complete(q, result)

            return result

    try:
        results = await asyncio.gather(*[run_one(q, i) for i, q in enumerate(questions)])
        return results
    finally:
        await agent.close()


# =============================================================================
# CLI
# =============================================================================

if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="ReAct Agent for Splunk (LiteLLM)")
    parser.add_argument("question", nargs="?", default="List the IAM users in Frothly's AWS environment")
    parser.add_argument("--model", default="gpt-4o-mini", help="LiteLLM model name (e.g., gpt-4o, vertex_ai/gemini-1.5-pro, vertex_ai/claude-opus-4-5@20251101)")
    parser.add_argument("--splunk-host", default=os.getenv("SPLUNK_HOST", "localhost"))
    parser.add_argument("--splunk-port", type=int, default=int(os.getenv("SPLUNK_PORT", "8089")))
    parser.add_argument("--max-iterations", type=int, default=15)
    parser.add_argument("--verbose", "-v", action="store_true")

    args = parser.parse_args()

    async def main():
        agent = ReactAgent(
            model=args.model,
            splunk_host=args.splunk_host,
            splunk_port=args.splunk_port,
            max_iterations=args.max_iterations,
            verbose=args.verbose,
        )
        result = await agent.run(args.question)
        await agent.close()

        print(f"\n{'='*60}")
        print(f"Model: {result.model}")
        print(f"Answer: {result.answer}")
        print(f"Status: {result.status.value}")
        print(f"Iterations: {result.iterations_used}")
        print(f"Submissions: {len(result.submissions)}")
        for i, sub in enumerate(result.submissions, 1):
            print(f"  [{i}] Round {sub['iteration']}: {sub['answer']}")

    asyncio.run(main())
