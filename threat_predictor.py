import pandas as pd
import matplotlib.pyplot as plt
from sklearn.cluster import KMeans
import os
import folium

#Load synthetic threat event data
df = pd.read_csv("synthetic_events.csv")

#Group by country and compute average threat level
country_scores = (
    df.groupby("country") ["severity_score"]
    .mean()
    .reset_index()
)
country_scores.columns = ["country", "avg_threat"]

#Visualize global threat trend over time
plt.figure(figsize = (10, 5))
(
    df.groupby("timestamp") ["severity_score"]
    .mean()
    .plot(marker = 'o')
)
plt.title("Average Daily Global Threat Level")
plt.ylabel("Severity Score")
plt.xlabel("Date")
plt.grid(True)
plt.tight_layout()
plt.show()


#CLuster by average threat severity
X = country_scores[["avg_threat"]]
kmeans = KMeans(n_clusters=3, random_state=42)
country_scores["risk_level"] = kmeans.fit_predict(X)

#Translate risk levels to human-friendly labels
level_map = {0: "LOW", 1: "MEDIUM", 2: "HIGH" }
country_scores["risk_label"] =  country_scores["risk_level"].map(level_map)

#Start with a global view
world_map = folium.Map(location = [20,0], zoom_start = 2)

#Approximate coordinates for demo countries
coords = {
    "USA": [37.7749, -122.4194],
    "China": [39.9042, 116.4074],
    "Germany": [52.52, 13.4050],
    "Russia": [55.7558, 37.6173],
    "UK": [51.5074, -0.1278],
    "India": [28.6139, 77.2090],
    "France": [48.8566, 2.3522],
    "Brazil": [-15.8267, -47.9218]
}

# Add circle markers for each country based on risk level
for _, row in country_scores.iterrows():
    country = row["country"]
    risk = row["risk_label"]
    threat = row["avg_threat"]

    if country in coords:
        folium.CircleMarker(
            location = coords[country],
            radius = 10,
            popup = f"{country}: {risk} ({threat: .2f})",
            color = "red" if risk == "HIGH" else "orange" if risk == "MEDIUM" else "green",
            fill = True,
            fill_opacity = 0.6
        ).add_to(world_map)

world_map.save("world_map.html")
print("[✔] Threat map saved as world_map.html")

import openai
from openai import OpenAI

OPENAI_API_KEY = "API KEY PLACE HOLDER LOL"
client = OpenAI(api_key = os.getenv("OPENAI_API_KEY"))


#Extract descriptions of high-severity events
summary_input = "\n".join(df[df["severity_score"] > 0.75]["description"].tolist())

response = client.chat.completions.create(
    model = "gpt-4o-mini",
    messages = [
        {
            "role": "system", "content": "You are a cybersecurity analyst. Analyze the following security incidents"
        },
        {
            "role": "user", "content": f"Summarize these incidents: \n {summary_input}"
        }
    ],
    temperature = 0.2
)

print("\n[AI SUMMARY]")
print(response.choices[0].message.content)
