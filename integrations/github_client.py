
import requests
import base64
import re


class GitHubClient:

    def __init__(self, token=None):
        self.base_url = "https://api.github.com"

        self.headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28"
        }

        if token:
            self.headers["Authorization"] = f"Bearer {token}"

    # ---------------------------------
    # FETCH PULL REQUEST
    # ---------------------------------

    def get_pull_request(self, owner, repo, pr_number):

        url = (
            f"{self.base_url}/repos/{owner}/{repo}"
            f"/pulls/{pr_number}"
        )

        response = requests.get(
            url,
            headers=self.headers,
            timeout=30
        )

        response.raise_for_status()

        return response.json()

    # ---------------------------------
    # FETCH ALL CHANGED PR FILES
    # ---------------------------------

    def get_pull_request_files(self, owner, repo, pr_number):

        url = (
            f"{self.base_url}/repos/{owner}/{repo}"
            f"/pulls/{pr_number}/files"
        )

        all_files = []
        page = 1

        while True:

            response = requests.get(
                url,
                headers=self.headers,
                params={
                    "per_page": 100,
                    "page": page
                },
                timeout=30
            )

            response.raise_for_status()

            files = response.json()

            if not files:
                break

            all_files.extend(files)

            if len(files) < 100:
                break

            page += 1

        return all_files

    # ---------------------------------
    # FETCH FILE CONTENT
    # ---------------------------------

    def get_file_content(
        self,
        owner,
        repo,
        file_path,
        commit_sha
    ):

        url = (
            f"{self.base_url}/repos/{owner}/{repo}"
            f"/contents/{file_path}"
        )

        response = requests.get(
            url,
            headers=self.headers,
            params={"ref": commit_sha},
            timeout=30
        )

        response.raise_for_status()

        file_data = response.json()

        if file_data.get("encoding") != "base64":
            raise ValueError("Unsupported file encoding.")

        content = base64.b64decode(
            file_data["content"]
        ).decode("utf-8")

        return content

    # ---------------------------------
    # EXTRACT CHANGED LINE NUMBERS
    # ---------------------------------

    def get_changed_lines(self, file_data):

        patch = file_data.get("patch")

        # GitHub may omit patches for large or binary files.
        if patch is None:
            return None

        changed_lines = set()
        new_line = 0

        for line in patch.splitlines():

            # Identify the beginning of a diff hunk.
            if line.startswith("@@"):

                match = re.search(
                    r"\+(\d+)(?:,\d+)?",
                    line
                )

                if match:
                    new_line = int(match.group(1))

                continue

            # Ignore diff metadata.
            if line.startswith("\\"):
                continue

            # Added or modified line.
            if line.startswith("+"):
                changed_lines.add(new_line)
                new_line += 1

            # Deleted line.
            elif line.startswith("-"):
                continue

            # Unchanged context line.
            else:
                new_line += 1

        return changed_lines
