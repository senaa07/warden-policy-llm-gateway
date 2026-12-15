import os

# Never let a unit test reach LangSmith, whatever the developer's .env holds.
os.environ["LANGSMITH_API_KEY"] = ""
